import assert from "node:assert/strict";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { buildCatalogue } from "../../tools/acts/index.js";
import { pinned } from "../../tools/pinned.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { STACK_NAMES } from "../install/contract.js";
import { GRANT_PROPAGATION_MS } from "../install/deploy-window.js";
import { parseTemplateStrict } from "../release/canon.js";
import { releaseCommand } from "../release/command.js";
import { dg, enc, hashOf, registerProtectedRegistryJourneys } from "./__fixtures__/registry-journeys.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { goAccount, requestedStackName } from "./bootstrap/__fixtures__/go-account.js";
import * as commands from "./command-lines.js";
import * as dispatch from "./dispatch.js";
import * as signing from "./first-signature.js";
import * as drafting from "./founding-draft.js";
import * as go from "./go.js";
import { GO_RESUME_EXIT } from "./go.js";
import * as pairing from "./pairing-aws.js";
import * as releaseReads from "./release.js";
import * as walk from "./walk.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every goAccount builds the acts catalogue; the first build pays seconds of deploy-policy generation. Pay it at
// import so it never lands inside a test's timeout (tools/acts/index.ts builds once per process).
buildCatalogue({ release: "v1.4.2" });

const ACCOUNT = "111122223333";

describe("ECS whole-walk approval with shipped deployment template pins", () => {
  registerProtectedRegistryJourneys("after-a08", goAccount, requestedStackName);

  it("replays the ECS walk at release timings with immediate window readback", async () => {
    const times = new Map(buildCatalogue({ release: "v1.4.2" }).acts.map((act) => [act.id, act.disclosure.typicalMs]));
    const steps = new Set<string>();
    const readbacks: Promise<readonly string[]>[] = [];
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      replayStep(id, world) {
        readbacks.push(world.port().attachedPolicies());
        steps.add(id);
        return times.get(id) ?? 0;
      },
    });
    try {
      const plan = await h.run({ tty: true });
      const sha = hashOf(plan.text);
      const began = h.now();
      const calls: { name: string; at: number }[] = [];
      const record = h.window.calls.push.bind(h.window.calls);
      vi.spyOn(h.window.calls, "push").mockImplementation((...names) => {
        calls.push(...names.map((name) => ({ name, at: h.window.nowMs })));
        return record(...names);
      });
      const bootstrap = await h.run({ sha });
      expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
      const result = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(result.code, result.errors).toBe(0);
      expect([...steps]).toEqual(expect.arrayContaining(["A02", "A05e", "A06", "A11e"]));
      expect(h.now() - began).toBe([...steps].reduce((total, id) => total + (times.get(id) ?? 0), 0));
      expect(h.windowSleeps.length).toBeGreaterThan(0);
      expect(h.windowSleeps.every((ms) => ms === GRANT_PROPAGATION_MS)).toBe(true);
      expect(bootstrap.text + result.text).not.toMatch(/settling/i);
      readbacks.push(h.window.port().attachedPolicies());
      for (const attached of await Promise.all(readbacks)) expect(attached).toEqual([]);
      const closes = calls.flatMap(({ name, at }, i) => {
        const next = calls[i + 1];
        if (!name.startsWith("DetachRolePolicy ") || next?.name.startsWith("DetachRolePolicy ")) return [];
        assert(next);
        return [next.at - at];
      });
      expect(closes.length).toBeGreaterThan(0);
      expect(Math.max(...closes)).toBeLessThanOrEqual(60_000);
    } finally {
      h.restore();
    }
  });

  it("refuses before workload submission when the older installer cannot read a runtime object version", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const stocked = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A05e" });
      expect(stocked).toMatchObject({ code: 1, interrupted: true });
      const olderBase = h.estate.stacks.get(STACK_NAMES.base);
      assert(olderBase?.template);
      const published = parseTemplateStrict(Buffer.from(olderBase.template));
      const {
        Resources: { InstallerBoundary: boundary },
      } = z
        .object({
          Resources: z.object({ InstallerBoundary: z.unknown() }),
        })
        .parse(published);
      assert(boundary);
      const policy = (
        boundary as {
          Properties: { PolicyDocument: { Statement: { Action: unknown; Resource: unknown }[] } };
        }
      ).Properties.PolicyDocument;
      const readVersions = policy.Statement.find((row) => row.Action === "s3:GetObjectVersion");
      assert(Array.isArray(readVersions?.Resource));
      const olderResources = readVersions.Resource.filter(
        (resource) => !JSON.stringify(resource).includes("/gate/runtime/*"),
      );
      expect(olderResources).toHaveLength(readVersions.Resource.length - 1);
      readVersions.Resource = olderResources;
      olderBase.template = JSON.stringify(published);

      const refused = await h.run({ sha, installer: true, approvedBootstrap: true, runtimeReadDenied: true });
      expect(refused.code, refused.errors + refused.text.slice(-2800)).toBe(65);
      expect(refused.errors).toMatch(
        /object gate\/runtime\/[a-f0-9]{64} could not be read by version.*base-update --to v1\.4\.2` first/,
      );
      expect(
        h.installer.calls.some(
          ({ action, input }) =>
            action === "GetObject" &&
            String(input.Key).startsWith("gate/runtime/") &&
            input.VersionId === h.runtimeObjects.get(String(input.Key))?.version,
        ),
      ).toBe(true);
      expect(
        h.estate.aws.calls.some(
          ({ action, input }) =>
            action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wardensec-a11e-"),
        ),
      ).toBe(false);
    } finally {
      h.restore();
    }
    // Under load this took 20.4 s. It stocks the release and resumes the approved walk against the older installer.
  }, 65_000);

  it("refuses a version issued for a different runtime settings object before A11e submits", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const refused = await h.run({ sha, installer: true, approvedBootstrap: true, runtimeForeignVersion: true });
      expect(refused.code).toBe(65);
      expect(refused.errors).toMatch(/gate\/runtime\/[a-f0-9]{64} could not be read by version/);
      expect(
        h.installer.calls.some(({ action, input }) => {
          const stored = h.runtimeObjects.get(String(input.Key));
          return action === "GetObject" && stored !== undefined && input.VersionId !== stored.version;
        }),
      ).toBe(true);
      expect(
        h.estate.aws.calls.some(
          ({ action, input }) =>
            action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wardensec-a11e-"),
        ),
      ).toBe(false);
    } finally {
      h.restore();
    }
    // Under load this took 17.5 s. It prepares and stocks the approved estate before testing the runtime settings refusal.
  }, 55_000);

  it.each([
    { name: "GenesisHash", stack: STACK_NAMES.gate, step: "A05e", value: "1".repeat(64) },
    {
      name: "BreakglassPrincipals",
      stack: STACK_NAMES.gate,
      step: "A05e",
      value: `arn:aws:iam::${ACCOUNT}:role/fixture-breakglass`,
    },
    { name: "ReleaseSha256", stack: STACK_NAMES.hub, step: "A06c", value: "1".repeat(64) },
    // A committed runtime value read back from the live stack changes the plan itself: the plan hash refuses first.
    {
      name: "WitnessAccountId",
      stack: STACK_NAMES.runtime,
      step: "A11e",
      value: `${"9".repeat(11)}1`,
      refusal: "The plan changed since that hash was taken. Nothing was applied.",
    },
    {
      name: "FootprintSize",
      stack: STACK_NAMES.runtime,
      step: "A11e",
      value: "large",
      refusal: "The plan changed since that hash was taken. Nothing was applied.",
    },
  ])(
    "refuses a change to approved $name before any later protected submit",
    async ({
      name,
      stack,
      step,
      value,
      refusal,
    }: {
      name: string;
      stack: string;
      step: string;
      value: string;
      refusal?: string;
    }) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: step });
        expect(paused.interrupted).toBe(true);
        const held = h.estate.stacks.get(stack);
        assert(held);
        const was = held.parameters[name];
        expect(was).not.toBe(value);
        held.parameters[name] = value;
        const submissions = () => h.estate.aws.calls.filter(({ action }) => action === "CreateChangeSet").length;
        const before = submissions();
        const rejected = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(rejected.code).not.toBe(0);
        expect(rejected.text + rejected.errors).toContain(refusal ?? name);
        // The plan-changed refusal names the parameter and, for a value that is not secret, both values.
        if (refusal)
          expect(rejected.errors).toContain(
            `${step} ${name}: approved ${was === "" ? "(empty)" : was}, this plan ${value}`,
          );
        expect(submissions()).toBe(before);
        expect(h.runtimeObjects.size).toBe(0);
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  it.each(["gate", "applier", "seal"] as const)(
    "recovers the A02 %s proposal from its write-ahead receipt without a second CREATE",
    async (cut) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        bootstrapProposalFaults: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        const stopped = await h.run({ sha, crashAfterA02Proposal: cut });
        expect(stopped.interrupted, stopped.errors + stopped.text.slice(-1500)).toBe(true);
        const matches = ({ action, input }: { action: string; input: Record<string, unknown> }) =>
          action === "CreateChangeSet" &&
          (cut === "gate"
            ? requestedStackName(input) === STACK_NAMES.gate
            : cut === "applier"
              ? requestedStackName(input) === "wardensec-applier" && input.ChangeSetType === "CREATE"
              : String(input.ChangeSetName).startsWith("wd-bootstrap-seal-"));
        expect(h.estate.aws.calls.filter(matches)).toHaveLength(1);
        if (cut !== "seal") {
          const operationReads = h.bootstrapOperationReads();
          const installer = await h.run({ sha, installer: true, approvedBootstrap: true });
          expect(installer.code, installer.errors).toBe(65);
          expect(h.bootstrapOperationReads()).toBe(operationReads);
          expect(installer.errors).toContain(
            cut === "gate"
              ? "GO_PREFLIGHT_CHANGED: Preflight changed (LAMBDA_CONCURRENCY)"
              : "A00 Preflight: refused (REVIEW_IN_PROGRESS)",
          );
          expect(h.estate.aws.calls.filter(matches)).toHaveLength(1);
        }
        const resumed = await h.run({ sha });
        expect(resumed.code, resumed.errors + resumed.text.slice(-3000)).toBe(GO_RESUME_EXIT);
        expect(h.estate.aws.calls.filter(matches)).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  it("executes the fresh protected CREATE when the first operation carries no token", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      untokenedProposalEvents: () => true,
    });
    try {
      const plan = await h.run({ tty: true });
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const result = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(result.code, result.errors).toBe(0);
      expect(h.bootstrapOperationReads()).toBeGreaterThan(0);
      expect(h.installer.calls.some(({ action }) => action === "ExecuteChangeSet")).toBe(true);
    } finally {
      h.restore();
    }
  });

  // The initial session verified the stack's creator. On restart a saved receipt survives missing event tokens.
  it.each(["token-bearing", "untokened"] as const)(
    "executes the acknowledged protected CREATE once after process death (%s events)",
    async (events) => {
      let resuming = false;
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        untokenedProposalEvents: (id) =>
          resuming && events === "untokened" && id.includes(`:stack/${STACK_NAMES.runtime}/`),
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const stopped = await h.run({ sha, installer: true, approvedBootstrap: true, crashAfterNetworkProposal: true });
        expect(stopped.interrupted).toBe(true);
        const earlier = h.estate.stacks.get(STACK_NAMES.runtime)?.changeSetId;
        assert(earlier);
        resuming = true;
        const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(resumed.code, resumed.errors + resumed.text.slice(-5000)).toBe(0);
        const related = h.installer.calls.filter(({ action, input }) =>
          action === "CreateChangeSet"
            ? requestedStackName(input) === STACK_NAMES.runtime && input.ChangeSetType === "CREATE"
            : ["DeleteChangeSet", "ExecuteChangeSet"].includes(action) &&
              String(input.ChangeSetName).includes("/wardensec-a05e-"),
        );
        expect(related.map(({ action }) => action)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
        expect(related[1]?.input.ChangeSetName).toBe(earlier);
        expect(related[1]?.input.ClientRequestToken).toBe(related[0]?.input.ClientToken);
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  it.each(["token-bearing", "untokened"] as const)(
    "executes the acknowledged global watchers proposal once after process death (%s events)",
    async (events) => {
      let resuming = false;
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        untokenedProposalEvents: (id) =>
          resuming && events === "untokened" && id.includes(`:stack/${STACK_NAMES.hubGlobal}/`),
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const stopped = await h.run({ sha, installer: true, approvedBootstrap: true, crashAfterGlobalProposal: true });
        expect(stopped.interrupted).toBe(true);
        const shell = h.estate.stacks.get(STACK_NAMES.hubGlobal);
        expect(shell?.status).toBe("REVIEW_IN_PROGRESS");
        const earlier = shell?.changeSetId;
        assert(earlier);
        resuming = true;
        const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(resumed.code, resumed.errors + resumed.text.slice(-5000)).toBe(0);
        const related = h.installer.calls.filter(({ action, input }) =>
          action === "CreateChangeSet"
            ? requestedStackName(input) === STACK_NAMES.hubGlobal
            : ["DeleteChangeSet", "ExecuteChangeSet"].includes(action) &&
              String(input.ChangeSetName).includes("/wardensec-a07-"),
        );
        expect(related.map(({ action }) => action)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
        expect(related[1]?.input.ChangeSetName).toBe(earlier);
        expect(related[1]?.input.ClientRequestToken).toBe(related[0]?.input.ClientToken);
        expect(h.estate.stacks.get(STACK_NAMES.hubGlobal)?.status).toMatch(/^(CREATE|UPDATE)_COMPLETE$/);
        expect(h.estate.stacks.get(STACK_NAMES.hubGlobal)?.parameters.EdgeZoneIds).toContain("ZFIXTURE123");
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  it("names the exact approved continuation when an indexed UPDATE no longer matches its approval", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
    });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const stopped = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        crashAfterRuntimeProposal: true,
      });
      expect(stopped.interrupted).toBe(true);
      const dir = join(h.root, "bootstrap-change-sets");
      const saved = readdirSync(dir)
        .filter((name) => name.endsWith(".proposal-intent.json"))
        .map((name) => {
          const file = join(dir, name);
          const envelope = JSON.parse(readFileSync(file, "utf8"));
          const body = JSON.parse(envelope.body);
          return { file, envelope, body };
        })
        .find(
          ({ body }) =>
            body.saved.request.ChangeSetType === "UPDATE" &&
            String(body.saved.request.ChangeSetName).startsWith("wardensec-a11e-"),
        );
      assert(saved);
      saved.body.saved.request.Description += " changed";
      writeFileSync(saved.file, JSON.stringify({ ...saved.envelope, body: JSON.stringify(saved.body) }));
      const before = h.installer.calls.filter(({ action }) =>
        ["CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"].includes(action),
      );
      const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(65);
      expect(refused.errors + refused.text).toContain(
        "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH: The saved request does not match its approval.",
      );
      expect(refused.errors).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
      expect(
        h.installer.calls.filter(({ action }) =>
          ["CreateChangeSet", "ExecuteChangeSet", "DeleteChangeSet"].includes(action),
        ),
      ).toEqual(before);
    } finally {
      h.restore();
    }
  }, 60_000);

  it.each(["process death", "failed cleanup"] as const)(
    "continues the earlier approved UPDATE after %s without another CREATE",
    async (failure) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const first = await h.run({
          sha,
          installer: true,
          approvedBootstrap: true,
          ...(failure === "process death"
            ? { crashAfterRuntimeProposal: true }
            : { omitWorkloadResource: true, holdWorkloadDelete: true }),
        });
        expect(first.code).toBe(1);
        if (failure === "process death") expect(first.interrupted).toBe(true);
        else expect(first.text + first.errors).toMatch(/Change set .*wardensec-a11e-.* could not be deleted/);
        expect(h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.Workload).toBe("off");
        const previous = h.installer.calls.filter(
          ({ action, input }) =>
            action === "CreateChangeSet" &&
            requestedStackName(input) === STACK_NAMES.runtime &&
            input.ChangeSetType === "UPDATE",
        );
        expect(previous).toHaveLength(1);
        const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(resumed.code, resumed.errors + resumed.text.slice(-7000)).toBe(0);
        const attempts = h.installer.calls.filter(
          ({ action, input }) =>
            action === "CreateChangeSet" &&
            requestedStackName(input) === STACK_NAMES.runtime &&
            input.ChangeSetType === "UPDATE",
        );
        expect(attempts).toEqual(previous);
        const changeSetName = previous[0]?.input.ChangeSetName;
        expect(
          h.installer.calls
            .filter(({ action, input }) =>
              action === "CreateChangeSet"
                ? input.ChangeSetName === changeSetName
                : action === "DeleteChangeSet" && String(input.ChangeSetName).includes(`/${String(changeSetName)}/`),
            )
            .map(({ action }) => action),
        ).toEqual(["CreateChangeSet", ...(failure === "failed cleanup" ? ["DeleteChangeSet"] : [])]);
        expect(
          h.appliedProtected.filter(
            ([step, input]) => step === "a11e" && requestedStackName(input) === STACK_NAMES.runtime,
          ),
        ).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    // Under load this took 33.5 s. It replaces the earlier change set and completes the approved walk.
    105_000,
  );

  it.each(["missing row", "module metadata"] as const)(
    "discards a workload change set with %s and resumes the original approval",
    async (fault) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const changed = await h.run({
          sha,
          installer: true,
          approvedBootstrap: true,
          view: "compact",
          ...(fault === "missing row" ? { omitWorkloadResource: true } : { moduleOnWorkloadPage: true }),
        });
        expect(changed.code, `${changed.errors}\n${changed.text}`).toBe(1);
        expect(changed.errors + changed.text).toContain(
          fault === "missing row"
            ? "The AWS change list differs from the approved resource list (ConsoleService). Nothing was executed."
            : "A11e stopped. Warden could not verify the AWS change list row for LaneService. Nothing was executed.",
        );
        if (fault === "module metadata") {
          expect(changed.errors).toContain("the AWS change list row for LaneService. Nothing was executed.");
          expect(changed.errors).toMatch(/Change set .+ was deleted\./);
          expect(changed.errors).toContain("warden setup plan");
          expect(changed.errors + changed.text).not.toContain("you stopped there");
        }
        expect(h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.Workload).toBe("off");
        expect(
          h.estate.aws.calls.some(
            ({ action, input }) =>
              action === "DeleteChangeSet" && String(input.ChangeSetName).includes("wardensec-a11e-"),
          ),
        ).toBe(true);
        const retry = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(retry.code, retry.errors).toBe(0);
      } finally {
        h.restore();
      }
    },
    // Under load this took 23.5 s. The approved walk must reach A11e, discard the change set and finish on resume.
    75_000,
  );

  it("stops before the paired first signature after a regional denial", async () => {
    const paired = vi.spyOn(signing, "pairFirstSignature").mockResolvedValue("landed");
    vi.spyOn(pairing, "setupPairingMailbox").mockReturnValue({
      offer: vi.fn(),
      candidate: vi.fn(),
      publishDraft: vi.fn(),
    });
    vi.spyOn(drafting, "issueFoundingDraft").mockImplementation(vi.fn().mockResolvedValue({ challenge: "fixture" }));
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      auditRegions: ["us-west-2"],
      deniedAuditRegion: "us-west-2",
    });
    try {
      const run = "af".repeat(12);
      const expires = new Date(h.now() + 120 * 60_000).toISOString();
      const first = await h.run({
        paired: true,
        tty: true,
        approve: true,
        view: "compact",
        runId: `${run}:plan`,
        expires,
      });
      expect(first.code, first.errors).toBe(74);
      const [sha] = readFileSync(join(h.root, `go-${run}.sha`), "utf8").split(" ");
      assert(sha);
      const approved = { paired: true as const, sha, expires, runId: `${run}:0` };
      expect((await h.run(approved)).code).toBe(GO_RESUME_EXIT);
      const done = await h.run({ ...approved, installer: true, approvedBootstrap: true });
      expect(done.code).not.toBe(0);
      expect(done.text).toContain("1 failed");
      expect(paired).not.toHaveBeenCalled();
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
    } finally {
      h.restore();
    }
  });

  it.each(["denied", "closed", "all", "later"] as const)(
    "submits forwarding before closing the bootstrap gate on a resumed walk (%s)",
    async (mode) => {
      const auditRegions = ["eu-west-1", "us-west-2", "ap-south-1"];
      const deployed: NonNullable<Parameters<typeof goAccount>[5]> = {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        auditRegions,
        ...(mode === "denied" ? { deniedAuditRegion: "us-west-2" } : {}),
      };
      const h = goAccount(false, false, undefined, "ecs", [], deployed);
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const session = { sha, installer: true, approvedBootstrap: true as const };
        if (mode === "later") {
          const paused = await h.run({ ...session, interruptBefore: "A11e close" });
          expect(paused.interrupted, paused.errors).toBe(true);
          expect(h.auditReads.length).toBeGreaterThanOrEqual(3);
          expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
        }
        if (deployed.deniedAuditRegion) {
          const failed = await h.run(session);
          expect(failed.code).not.toBe(0);
          expect(failed.text).toContain("2 of 3 Regions covered, 1 failed");
          expect(failed.text).toContain("Failed Regions: us-west-2");
          expect(failed.text).toContain("REGION_READ_FAILED");
          expect(failed.text).toContain(`--plan-sha ${sha}`);
          expect(h.estate.stacks.has("wardensec-member-audit-us-west-2")).toBe(false);
          const gate = h.estate.stacks.get(STACK_NAMES.gate);
          assert(gate);
          expect(gate.parameters.GateBootstrap).toBe("yes");
          delete deployed.deniedAuditRegion;
        }
        const done = await h.run(session);
        const summary = done.text.slice(done.text.lastIndexOf("Regional forwarding:"));
        expect(done.code, done.errors + summary.slice(0, 320)).toBe(0);
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
        expect(h.auditReads.length).toBeGreaterThanOrEqual(3);
        expect(h.auditReads.every((read) => read.marker === "yes")).toBe(true);
        const reads = h.auditReads.length;
        if (mode === "later") {
          const finished = await h.run(session);
          expect(finished.code, finished.errors).toBe(0);
          expect(h.auditReads).toHaveLength(reads);
          expect(finished.text).not.toContain("Regional forwarding:");
        }
        expect(summary).toContain("12 of 12 steps are done.");
        expect(summary).toContain("The console is ready to open. Sign in now.");
        expect(summary).toContain("Open https://console.wardensec.example.com");
        expect(summary).toContain("3 of 3 Regions covered, 0 failed");
        for (const region of auditRegions)
          expect(h.estate.stacks.get(`wardensec-member-audit-${region}`)?.status).toBe("CREATE_COMPLETE");
        if (mode === "closed") {
          // A previously completed walk closed bootstrap without this Region's stack or receipt.
          h.estate.stacks.delete("wardensec-member-audit-us-west-2");
          writeFileSync(join(h.root, "regional-audit-done.txt"), "eu-west-1\nap-south-1\n");
          const start = h.estate.aws.calls.length;
          const closed = await h.run(session);
          expect(closed.code).not.toBe(0);
          expect(closed.errors).toContain("Uncovered Regions: us-west-2.");
          expect(closed.errors).toContain("Bootstrap access is closed");
          const writes = h.estate.aws.calls
            .slice(start)
            .filter((call) => ["CreateChangeSet", "ExecuteChangeSet"].includes(call.action));
          expect(writes).toEqual([]);
          expect(h.estate.stacks.has("wardensec-member-audit-us-west-2")).toBe(false);
        }
      } finally {
        h.restore();
      }
    },
    75_000,
  );

  it("explains a lost workload readback before standalone close", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      const sha = hashOf(plan.text);
      const session = { sha, installer: true, approvedBootstrap: true as const };
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      expect((await h.run({ ...session, interruptBefore: "A11e close" })).interrupted).toBe(true);
      const actual = walk.walkOf;
      let read = false;
      const later = vi.spyOn(walk, "walkOf").mockImplementation((input) => {
        const w = actual(input);
        if (!read) {
          read = true;
          return w;
        }
        return {
          ...w,
          lines: w.lines.map((line) => (line.act.id === "A11e" ? { ...line, state: "blocked" as const } : line)),
        };
      });
      const result = await h.run({ ...session, step: "do", act: "A11e" });
      expect(later.mock.calls.length).toBeGreaterThan(1);
      expect(result.code).toBe(65);
      expect(result.errors).toContain("A11e close requires a verified ECS workload");
      expect(result.errors).toContain("setup go");
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
    } finally {
      h.restore();
    }
  });

  it.each(["go", "do"] as const)(
    "resumes the protected close on %s without repeating completed regional submissions",
    async (command) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        auditRegions: [
          "ap-northeast-1",
          "ap-northeast-2",
          "ap-northeast-3",
          "ap-south-1",
          "ap-southeast-1",
          "ap-southeast-2",
          "ca-central-1",
          "eu-north-1",
          "eu-west-1",
          "eu-west-2",
          "eu-west-3",
          "sa-east-1",
          "us-east-1",
          "us-east-2",
          "us-west-1",
          "us-west-2",
        ],
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const session = { installer: true, approvedBootstrap: true as const };
        const paused = await h.run({ sha, ...session, interruptBefore: "A11e close" });
        expect(paused.interrupted, paused.errors).toBe(true);
        const start = h.estate.aws.calls.length;
        if (command === "do") {
          const card = await h.run({ ...session, step: "show", act: "A11e" });
          expect(card.code, card.errors).toBe(0);
          expect(card.text.replace(/\\\n */g, "")).toContain(`--step A11e --plan-sha ${sha}`);
        }
        const done = await h.run({ ...session, sha, ...(command === "do" ? { step: command, act: "A11e" } : {}) });
        expect(done.code, done.errors).toBe(0);
        expect(paused.text).toContain("16 of 16 Regions covered");
        expect(h.auditReads.every((read) => read.marker === "yes")).toBe(true);
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
        const calls = h.estate.aws.calls.slice(start);
        expect(calls.filter((c) => String(c.input.StackName).includes("wardensec-member-audit"))).toHaveLength(0);
        expect(
          calls.filter((c) => c.action === "CreateChangeSet" && requestedStackName(c.input) === STACK_NAMES.gate),
        ).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    90_000,
  );

  describe("a session that ends after A05e", () => {
    const ssoActor = `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`;
    const first = "ab".repeat(12);
    const fresh = "cd".repeat(12);
    // An approved plan builds through A05e, then its AWS session ends before the hub.
    const endAfterA05e = async (h: ReturnType<typeof goAccount>, parameters: string[] = []) => {
      const expires = new Date(h.now() + 60 * 60_000).toISOString();
      const approved = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        runId: `${first}:plan`,
        expires,
        parameters,
      });
      expect(approved.code, approved.errors).toBe(74);
      const [sha] = readFileSync(join(h.root, `go-${first}.sha`), "utf8").split(" ");
      assert(sha);
      expect((await h.run({ sha, runId: `${first}:0`, expires, parameters })).code).toBe(GO_RESUME_EXIT);
      const ended = await h.run({
        sha,
        runId: `${first}:0`,
        expires,
        parameters,
        installer: true,
        approvedBootstrap: true,
        interruptBefore: "A06",
      });
      expect(ended.interrupted).toBe(true);
      expect(h.estate.stacks.has(STACK_NAMES.runtime)).toBe(true);
      expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
      return sha;
    };
    const rows = (h: ReturnType<typeof goAccount>) =>
      h
        .journal()
        .trim()
        .split("\n")
        .map(
          (line) =>
            JSON.parse(line) as {
              act_id?: string;
              event?: string;
              status?: string;
              stack_id?: string;
              evidence?: unknown;
            },
        );
    const receipts = (h: ReturnType<typeof goAccount>, act: string, stack: string, sha: string) =>
      rows(h).filter(
        (row) =>
          row.act_id === act &&
          row.status === "runtime-source" &&
          JSON.stringify(row.evidence).includes(`{"label":"stack","value":"${stack}"}`) &&
          JSON.stringify(row.evidence).includes(`{"label":"whole approval","value":"${sha}"}`),
      );

    it("stops an hour-long export before approval when the plan needs longer", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        h.useNamedRole();
        vi.spyOn(go, "installEstimateMinutes").mockReturnValue(75);
        const expires = new Date(h.now() + 60 * 60_000).toISOString();
        const plan = await h.run({ tty: true, approve: true, runId: `${first}:plan`, expires });
        expect(plan.code, plan.errors).toBe(65);
        expect(plan.errors).toContain("SETUP_SESSION_TOO_SHORT");
        expect(plan.errors).toContain(expires);
        expect(plan.errors).toContain("75 minutes");
        expect(plan.asked).toEqual([]);
        expect(h.estate.stacks.size).toBe(0);
      } finally {
        h.restore();
      }
    });

    it("pins the verified source through the resumed writes and refuses every other scope", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const sha = await endAfterA05e(h);
        h.setNow(h.now() + 70 * 60_000);
        const expires = h.now() + 60 * 60_000;
        const other = recordingAws({
          "sts:GetCallerIdentity": () => ({
            Account: ACCOUNT,
            Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Other/second`,
          }),
        });
        const otherWindow = new WindowWorld(ACCOUNT);
        const scope = { account: ACCOUNT, region: "eu-central-1", partition: "aws" };
        const run = dispatch.releaseSetupCommand;
        const hints = vi.spyOn(commands, "setupHint");
        const sourceCalls = h.approvedSource.calls.length;
        let acquisitions = 0;
        vi.spyOn(dispatch, "releaseSetupCommand").mockImplementationOnce((argv, deps) => {
          const load = deps.bootstrapSource;
          assert(load);
          return run(argv, {
            ...deps,
            bootstrapSource: (requested) => {
              const source = load(requested);
              assert(source);
              if (++acquisitions === 1) return source;
              return { ...source, aws: other, window: otherWindow.port() };
            },
          });
        });
        const result = await h.run({
          sha,
          runId: `${first}:0`,
          installer: true,
          approvedBootstrap: true,
          expires: new Date(expires).toISOString(),
          renewedSource: { actor: ssoActor, expires, issuedAt: h.now() - 200 },
        });
        expect(acquisitions).toBe(1);
        expect(result.code, result.errors).toBe(0);
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(true);
        const actions = h.approvedSource.calls.slice(sourceCalls).map((call) => call.action);
        expect(actions[0]).toBe("GetCallerIdentity");
        expect(actions).toContain("AssumeRole");
        // The final plan hint is built with the execution dependencies. Probe that same provider directly.
        const pinned = hints.mock.calls.filter(([, verb]) => verb === "plan").at(-1)?.[0].bootstrapSource;
        assert(pinned);
        expect(pinned(scope)?.aws).toBe(h.approvedSource);
        for (const change of [{ account: "123456789012" }, { region: "us-west-2" }, { partition: "aws-cn" }])
          expect(pinned({ ...scope, ...change })).toBeNull();
        expect(acquisitions).toBe(1);
        expect(other.calls).toEqual([]);
        expect(otherWindow.calls).toEqual([]);
      } finally {
        h.restore();
      }
    });

    it("rejects a source issued before approval even at the receipt expiry", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const start = h.now();
        const sha = await endAfterA05e(h);
        const expires = start + 60 * 60_000;
        const releaseRead = vi.spyOn(releaseReads, "readReleaseAt");
        const count = h.estate.aws.calls.length;
        const result = await h.run({
          sha,
          runId: `${first}:0`,
          installer: true,
          approvedBootstrap: true,
          expires: new Date(expires).toISOString(),
          renewedSource: { actor: ssoActor, expires, issuedAt: start - 1 },
        });
        expect(result.code).not.toBe(0);
        expect(result.errors).toContain("source session could not be verified against the approved role");
        expect(releaseRead).not.toHaveBeenCalled();
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
        expect(
          h.estate.aws.calls
            .slice(count)
            .filter(({ action }) => /^(Create|Execute|Update|Delete|Put|Attach)/.test(action)),
        ).toEqual([]);
      } finally {
        h.restore();
      }
    });

    it("refuses a different source role even when the expiry matches the receipt", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const expires = h.now() + 60 * 60_000;
        const sha = await endAfterA05e(h);
        const result = await h.run({
          sha,
          runId: `${first}:0`,
          installer: true,
          approvedBootstrap: true,
          expires: new Date(expires).toISOString(),
          renewedSource: { expires, actor: `arn:aws:sts::${ACCOUNT}:assumed-role/Other/renewed` },
        });
        expect(result.errors).toContain("The source session could not be verified");
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
      } finally {
        h.restore();
      }
    });

    it.each([
      "before approval",
      "future issuance",
      "issued at expiry",
      "expired",
      "invalid expiry",
      "invalid issuance",
    ] as const)("rejects renewed evidence with %s before any write", async (fault) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const approved = h.now();
        const sha = await endAfterA05e(h);
        h.setNow(h.now() + 70 * 60_000);
        const now = h.now();
        const issued =
          fault === "before approval"
            ? approved - 1000
            : fault === "future issuance"
              ? now + 1000
              : fault === "invalid issuance"
                ? now - 0.5
                : now - 2000;
        const expiry =
          fault === "issued at expiry"
            ? issued
            : fault === "expired"
              ? now
              : fault === "invalid expiry"
                ? now + 0.5
                : now + 60 * 60_000;
        const count = h.estate.aws.calls.length;
        const releaseRead = vi.spyOn(releaseReads, "readReleaseAt");
        const result = await h.run({
          sha,
          runId: `${first}:0`,
          installer: true,
          approvedBootstrap: true,
          expires: new Date(now + 60 * 60_000).toISOString(),
          renewedSource: { actor: ssoActor, expires: expiry, issuedAt: issued },
        });
        expect(result.code).not.toBe(0);
        expect(releaseRead).not.toHaveBeenCalled();
        expect(result.errors).toContain(
          fault === "expired" ? "GO_SESSION_ENDED" : "The source session could not be verified",
        );
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
        expect(
          h.estate.aws.calls
            .slice(count)
            .filter(({ action }) => /^(Create|Execute|Update|Delete|Put|Attach)/.test(action)),
        ).toEqual([]);
      } finally {
        h.restore();
      }
    });

    it.each([
      ["renewed", ssoActor, true],
      ["different SSO user", ssoActor.replace("you@", "other@"), false],
      ["new role session", `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/renewed`, true],
      ["unrelated", `arn:aws:sts::${ACCOUNT}:assumed-role/Other/renewed`, false],
      ["absent", undefined, false],
    ] as const)(
      "requires fresh source evidence beyond the original role expiry (%s)",
      async (mode, actor, accepted) => {
        const h = goAccount(false, false, undefined, "ecs", [], {
          dns: "route53-here",
          protected: true,
          wholeWalk: true,
        });
        try {
          if (mode === "new role session") h.useNamedRole();
          const sha = await endAfterA05e(h);
          h.setNow(h.now() + 70 * 60_000);
          h.setSourceTimeOffset(-200);
          const expires = h.now() + 60 * 60_000;
          const result = await h.run({
            sha,
            runId: `${first}:0`,
            expires: new Date(expires).toISOString(),
            installer: true,
            approvedBootstrap: true,
            ...(actor === undefined ? {} : { renewedSource: { expires, actor } }),
          });
          if (accepted) {
            expect(result.code, result.errors).toBe(0);
            expect(result.text.match(/steps already in place/g)).toHaveLength(1);
            expect(result.text + result.errors).not.toMatch(/SESSION_EXPIRED|A02 .*already done/);
          } else {
            expect(result.code).not.toBe(0);
            if (mode !== "absent")
              expect(result.errors).toContain("source session could not be verified against the approved role");
            expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
          }
        } finally {
          h.restore();
        }
      },
    );

    it.each([
      { dns: "already visible", waitForSoa: false },
      { dns: "initially missing", waitForSoa: true },
    ])(
      "resumes the approved plan at A06 with console DNS $dns",
      async ({ waitForSoa }) => {
        const h = goAccount(false, false, undefined, "ecs", [], {
          dns: "route53-here",
          protected: true,
          wholeWalk: true,
          countSettles: true,
        });
        try {
          const sha = await endAfterA05e(h);
          // The launcher copies the fresh source at .500 of a second; the hub's session is asked for at .700. STS
          // states the session's end in whole seconds, before the approved source time plus the window.
          h.setNow(h.now() + 70 * 60_000 + 700);
          h.setSourceTimeOffset(-200);
          const renewed = new Date(Math.floor(h.now() / 1000) * 1000 + 60 * 60_000).toISOString();
          const resumed = await h.run({ sha, runId: `${fresh}:plan`, expires: renewed });
          expect(resumed.code, resumed.errors).toBe(74);
          if (waitForSoa) h.waitForConsoleSoa();
          const rest = await h.run({
            sha,
            runId: `${fresh}:0`,
            expires: renewed,
            installer: true,
            approvedBootstrap: true,
          });
          expect(rest.errors).not.toContain("The approved bootstrap session could not be issued");
          expect(rest.code, rest.errors).toBe(0);
          expect(h.settleWaits).toHaveLength(11);
          expect(h.consoleSoaReads()).toBe(waitForSoa ? 1 : 0);
          expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(true);
          expect(h.journal().match(/"act_id":"-","event":"approved"/g)).toHaveLength(1);
        } finally {
          h.restore();
        }
      },
      120_000,
    );

    it("names the approved plan's resume line, with its typed parameters, when A06's session is refused", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const parameters = ["--parameter", "CreateUnusedAccessAnalyzer=false"];
        const sha = await endAfterA05e(h, parameters);
        h.setNow(h.now() + 70 * 60_000);
        const renewed = new Date(h.now() + 60 * 60_000).toISOString();
        expect((await h.run({ sha, runId: `${fresh}:plan`, expires: renewed, parameters })).code).toBe(74);
        // The line GO_SESSION_ENDED prints for this approved plan.
        const ended = await h.run({ sha, runId: `${fresh}:0`, expires: new Date(h.now()).toISOString(), parameters });
        expect(ended.code, ended.errors).toBe(65);
        const resume = /^Next:\n {2}(.+)$/m.exec(ended.errors)?.[1];
        expect(resume).toMatch(pinned("setup go", ` --plan-sha ${sha} --parameter CreateUnusedAccessAnalyzer=false`));
        h.refuseBootstrapSession(true);
        const refused = await h.run({
          sha,
          runId: `${fresh}:0`,
          expires: renewed,
          parameters,
          installer: true,
          approvedBootstrap: true,
        });
        expect(refused.code).not.toBe(0);
        expect(refused.errors).toContain("A06: The approved bootstrap session could not be issued for this stack.");
        expect(refused.errors).toContain(`Next:\n  ${resume}\n`);
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
      } finally {
        h.restore();
      }
    }, 120_000);

    it("carries the unchanged A05e receipt into a fresh plan approved after the session ended", async () => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const sha = await endAfterA05e(h);
        h.setNow(h.now() + 70 * 60_000);
        const renewed = new Date(h.now() + 60 * 60_000).toISOString();
        const approved = await h.run({
          tty: true,
          view: "compact",
          approve: true,
          runId: `${fresh}:plan`,
          expires: renewed,
        });
        expect(approved.code, approved.errors).toBe(74);
        const [next] = readFileSync(join(h.root, `go-${fresh}.sha`), "utf8").split(" ");
        assert(next);
        expect(next).not.toBe(sha);
        const rest = await h.run({
          sha: next,
          runId: `${fresh}:0`,
          expires: renewed,
          installer: true,
          approvedBootstrap: true,
        });
        expect(rest.errors).not.toContain("no approved settings could be verified");
        expect(rest.code, rest.errors).toBe(0);
        // One receipt under the new approval, bound to the stack the first approval created.
        const created = rows(h).find((row) => row.act_id === "A05e" && row.event === "submitted")?.stack_id;
        expect(created).toMatch(new RegExp(`:stack/${STACK_NAMES.runtime}/`));
        expect(receipts(h, "A05e", STACK_NAMES.runtime, next).map((row) => row.stack_id)).toEqual([created]);
        const superseded = await h.run({ sha, runId: `${"ef".repeat(12)}:plan`, expires: renewed });
        expect(superseded.errors).toContain("A later plan was approved");
      } finally {
        h.restore();
      }
    }, 120_000);
  });

  it("refuses A06 before reading archive versions after the exact A02 base was replaced", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const run = "e1".repeat(12);
      const expires = new Date(h.now() + 3_600_000).toISOString();
      const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${run}:plan`, expires });
      expect(plan.code, plan.errors).toBe(74);
      const [sha] = readFileSync(join(h.root, `go-${run}.sha`), "utf8").split(" ");
      assert(sha);
      const session = { sha, runId: `${run}:0`, expires };
      expect((await h.run(session)).code).toBe(GO_RESUME_EXIT);
      const paused = await h.run({ ...session, installer: true, approvedBootstrap: true, interruptBefore: "A06" });
      expect(paused.interrupted).toBe(true);
      h.beforeApprovedBaseRead(() => {
        h.estate.stackUuids.set(STACK_NAMES.base, "00000000-0000-0000-0000-999999999999");
      });
      const archiveReads = () =>
        h.approvedSource.calls.filter(
          ({ action, input }) => action === "HeadObject" && String(input.Key).startsWith("code/"),
        ).length;
      const start = archiveReads();
      const refused = await h.run({ ...session, installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(65);
      expect(refused.errors).toContain("The A02 base stack for the approved hub archive bucket could not be verified");
      expect(archiveReads()).toBe(start);
      expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
    } finally {
      h.restore();
    }
  }, 60_000);

  it.each([
    { step: "A06c", input: "Gate parameter" },
    { step: "A06c", input: "Gate identity" },
    { step: "A06c", input: "hub parameter" },
    { step: "A06c", input: "hub identity" },
    { step: "A11e close", input: "Gate parameter" },
  ] as const)(
    "checks the carried $input before $step submits",
    async ({ step, input }) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const paused = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: step });
        expect(paused.interrupted).toBe(true);
        const gate = h.estate.stacks.get(STACK_NAMES.gate);
        const hub = h.estate.stacks.get(STACK_NAMES.hub);
        assert(hub && gate);
        if (input === "Gate parameter") gate.parameters.OwnerEmail = "changed-operator@example.test";
        if (input === "Gate identity")
          h.estate.stackUuids.set(STACK_NAMES.gate, "00000000-0000-0000-0000-999999999999");
        if (input === "hub parameter") hub.parameters.StateRetentionDays = "800";
        if (input === "hub identity") h.estate.stackUuids.set(STACK_NAMES.hub, "00000000-0000-0000-0000-999999999999");
        const creates = () =>
          h.estate.aws.calls.filter(
            ({ action, input }) => action === "CreateChangeSet" && requestedStackName(input) === STACK_NAMES.gate,
          ).length;
        const count = creates();
        const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(refused.code).toBe(1);
        expect(refused.errors + refused.text).toContain(
          {
            "Gate parameter": "wardensec-gate: the approved OwnerEmail could not be verified",
            "Gate identity": "wardensec-gate: the approved stack identity changed",
            "hub parameter": "wardensec-hub: the approved StateRetentionDays could not be verified",
            "hub identity": "wardensec-hub: no approved settings could be verified for this stack",
          }[input],
        );
        expect(creates()).toBe(count);
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  // The live ECS walk: the session ended after A10b's change set was submitted and before it was executed, so the edge
  // still holds A10's settings while the journal holds A10b's approved receipt. The resume of the same approved plan
  // must re-drive A10b, never stop on its own unexecuted receipt.
  it("re-drives A10b after a session that ended before its change set was executed", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const edgeReady = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A10b" });
      expect(edgeReady.interrupted).toBe(true);
      expect(h.estate.stacks.get(STACK_NAMES.edge)?.parameters.EdgeDeletionProtection).toBe("off");
      const ended = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        interruptOn: "wardensec-edge: 1 AWS change",
      });
      expect(ended.interrupted).toBe(true);
      const a10b = h
        .journal()
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { act_id?: string; event?: string; status?: string })
        .filter((row) => row.act_id === "A10b");
      expect(a10b.map(({ event, status }) => `${event}:${status ?? ""}`)).toEqual(
        expect.arrayContaining(["approved:runtime-source", "submitted:UPDATE"]),
      );
      expect(a10b.some(({ event }) => event === "executed")).toBe(false);
      expect(h.estate.stacks.get(STACK_NAMES.edge)?.parameters.EdgeDeletionProtection).toBe("off");
      const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(resumed.errors).not.toContain("the approved EdgeDeletionProtection could not be verified");
      expect(resumed.code, resumed.errors).toBe(0);
      expect(h.estate.stacks.get(STACK_NAMES.edge)?.parameters.EdgeDeletionProtection).toBe("on");
    } finally {
      h.restore();
    }
  }, 60_000);

  it("refuses to carry a changed signer archive version into A10b", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const edgeReady = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A10b" });
      expect(edgeReady.interrupted).toBe(true);
      const edge = h.estate.stacks.get(STACK_NAMES.edge);
      assert(edge);
      edge.parameters.SignerCodeVersion = "version-from-a-different-object";
      const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
      expect(refused.code).toBe(65);
      expect(refused.errors).toContain("the approved SignerCodeVersion could not be verified");
      expect(
        h.estate.aws.calls.some(
          ({ action, input }) =>
            action === "CreateChangeSet" && String(input.ChangeSetName).startsWith("wardensec-a10b-"),
        ),
      ).toBe(false);
    } finally {
      h.restore();
    }
  }, 60_000);

  it("refuses the live tagged Gate proposal and retains the exact dynamic cause before deletion", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const sha = hashOf(plan.text);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const result = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        taggedGateRows: true,
        view: "compact",
      });
      expect(result.code).toBe(1);
      expect(result.errors).toContain("CloudFormation returned an unsupported change for GateInvokedBySchedule.");
      expect(result.errors).toMatch(/Nothing was executed\. Change set .* was deleted\./);
      expect(h.appliedProtected.some(([step]) => step === "a06c")).toBe(false);
      const logs = readdirSync(h.root)
        .filter((name) => /^run-.*\.log$/.test(name))
        .flatMap((name) => readFileSync(join(h.root, name), "utf8").split("\n"));
      const row = logs.find(
        (line) =>
          line.startsWith("Refused AWS change row for ") &&
          line.includes('"LogicalResourceId":"GateInvokedBySchedule"'),
      );
      expect(row).toContain('"CausingEntity":"SchedulerRole.Arn"');
      expect(row).toContain('"Evaluation":"Dynamic"');
      expect(row).toContain('"RequiresRecreation":"Always"');
    } finally {
      h.restore();
    }
  }, 60_000);

  it.each([false, true])(
    "refuses unsupported Gate metadata on page two with delete denied: %s",
    async (deny) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        const sha = hashOf(plan.text);
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const refused = await h.run({
          sha,
          installer: true,
          approvedBootstrap: true,
          view: "compact",
          moduleOnGatePage: true,
          privateGateRowValues: true,
          ...(deny ? { holdGateDelete: true } : {}),
        });
        expect(refused.code).toBe(1);
        const page = h.estate.aws.calls.find(
          ({ action, input }) => action === "DescribeChangeSet" && input.NextToken === "gate-rows-page-2",
        );
        assert(page);
        const arn = String(page.input.ChangeSetName);
        expect(arn).toMatch(/:changeSet\/wardensec-a06c-/);
        expect(refused.errors + refused.text).toContain(
          deny
            ? `Could not verify that change set ${arn} was deleted. Run warden setup go again.`
            : "CloudFormation returned an unsupported change for GateAlias",
        );
        expect(refused.errors).toContain("A06c stopped:");
        expect(refused.errors).toContain("Nothing was executed.");
        if (!deny) expect(refused.errors).toContain(`Change set ${arn} was deleted.`);
        expect(refused.errors).not.toContain("Warden could not finish this step.");
        expect(h.appliedProtected.some(([step]) => step === "a06c")).toBe(false);
        const log = readdirSync(h.root)
          .filter((name) => /^run-.*\.log$/.test(name))
          .map((name) => readFileSync(join(h.root, name), "utf8"))
          .join("\n");
        expect(log).toContain('"Path":"/Properties/FunctionVersion"');
        expect(log).toContain('"CausingEntity":"GateVersion.Version"');
        expect(log).toContain('"ModuleInfo"');
        const diagnostics = log.split("\n").filter((line) => line.includes("Unknown AWS change fields "));
        for (const [index, marker] of [
          "PrivateMarkerChange",
          "PrivateMarkerResource",
          "PrivateMarkerDetail",
          "PrivateMarkerTarget",
        ].entries()) {
          const digest = dg(enc(marker)).slice(7, 23);
          expect(log.includes(marker), "unknown member reached the written log").toBe(false);
          expect(log).toContain(digest);
          if (index < 2) expect(diagnostics.some((line) => line.includes(digest))).toBe(true);
        }
        for (const marker of ["quoted", "escaped", "newline", "unicode", "unknown-value-marker"])
          expect(log.includes(marker), `value marker ${marker} reached the written log`).toBe(false);
        const retry = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(retry.code, retry.errors + retry.text.slice(-1500)).toBe(0);
        expect(h.appliedProtected.filter(([step]) => step === "a06c")).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    60_000,
  );

  it("keeps the guided A05e session guard after A02 and A03 and offers whole-walk approval", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "elsewhere", protected: true });
    try {
      for (const [act, installer] of [
        ["A02", false],
        ["A03", true],
      ] as const) {
        const shown = await h.run({ step: "show", act, installer });
        expect(shown.code, shown.errors).toBe(0);
        const sha = /--plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1];
        assert(sha);
        const done = await h.run({ step: "do", act, installer, sha });
        expect(done.code, done.errors).toBe(0);
      }
      expect(h.estate.stacks.has("wardensec-applier")).toBe(true);
      expect(h.changed.has(STACK_NAMES.runtime)).toBe(false);
      expect(h.changed.has(STACK_NAMES.hub)).toBe(false);

      const guided = await h.run({ plain: true, tty: true, installer: true });
      expect(guided.code).toBe(65);
      expect(guided.errors).toContain(
        `A05e requires the administrator's approved setup session. Run ${releaseCommand("setup", "go", [], "v1.4.2")}.`,
      );
      const resumed = await h.run({ tty: true });
      expect(resumed.code, resumed.errors).toBe(0);
      const resumedHash = hashOf(resumed.text);
      expect(h.applied).toEqual([]);
      const stale = await h.run({ installer: true, sha: "0".repeat(64), approvedBootstrap: true });
      expect(stale.errors).toContain("The plan changed since that hash was taken.");
      expect(h.approvedSource.calls).toEqual([]);

      const mismatched = await h.run({
        installer: true,
        sha: resumedHash,
        approvedBootstrap: true,
        omitNetworkResource: true,
      });
      expect(mismatched.errors).toContain("The AWS change list differs from the approved resource list (S3Endpoint).");
      expect(h.estate.stacks.has(STACK_NAMES.runtime)).toBe(false);
      expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
      const before = h.approvedSource.calls.length;
      const applied = await h.run({ installer: true, sha: resumedHash, approvedBootstrap: true });
      expect(applied.errors + applied.text).toContain("A06c could not read its protected template");
      expect(h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.Workload).toBe("off");
      const network = h.estate.stacks.get(STACK_NAMES.runtime);
      expect(h.estate.stacks.get(STACK_NAMES.hub)?.parameters).toMatchObject({
        Hosting: "ecs",
        VpcId: network?.outputs.VpcId,
        ReuseEndpointIds: network?.outputs.InterfaceEndpointIds,
        EcsChecksSubnetId: network?.outputs.ProxySubnetId,
        EcsEndpointSecurityGroupId: network?.outputs.EndpointSecurityGroupId,
        ReuseS3EndpointId: network?.outputs.S3EndpointId,
      });
      const scopes = h.approvedSource.calls.slice(before).filter(({ action }) => action === "AssumeRole");
      expect(scopes).toHaveLength(2);
      expect(scopes[0]?.input.Policy).toContain("stack/wardensec-ecs/");
      expect(scopes[1]?.input.Policy).toContain("stack/wardensec-hub/");
    } finally {
      h.restore();
    }
  });

  it.each(["route53-here", "elsewhere"] as const)(
    "finishes %s setup with a new approval after guided foundations",
    async (dns) => {
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns,
        protected: true,
        wholeWalk: true,
        countSettles: true,
      });
      try {
        expect(h.estate.stacks.size).toBe(0);
        for (const [act, installer] of [
          ["A02", false],
          ["A03", true],
        ] as const) {
          const shown = await h.run({ step: "show", act, installer });
          expect(shown.code, shown.errors).toBe(0);
          const sha = /--plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1];
          assert(sha);
          const done = await h.run({ step: "do", act, installer, sha });
          expect(done.code, done.errors).toBe(0);
        }
        expect(readFileSync(join(h.root, "install-id"), "utf8").trim()).toBe(
          h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallId,
        );
        expect(h.estate.stacks.has(STACK_NAMES.runtime)).toBe(false);
        expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
        const plan = await h.run({ tty: true });
        expect(plan.code, plan.errors).toBe(0);
        expect(plan.text).toContain("OwnVpc (AWS::EC2::VPC)");
        expect(plan.text).toContain("Modifies 0 resources. Replaces 0 resources. Removes 0 resources.");
        const rest = await h.run({ sha: hashOf(plan.text), installer: true, approvedBootstrap: true });
        expect(rest.code, rest.errors + rest.text.slice(-7000)).toBe(0);
        // Only the edge operation and close exceed the guided foundation's 15-minute trust window.
        expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallerMfaWindow).toBe("900");
        const split = h
          .journal()
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line))
          .filter((row) => row.status === "per-step window budget");
        expect(split.map((row) => row.act_id)).toEqual(["A10"]);
        expect(h.settleWaits).toHaveLength(12);
        expect(h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.Workload).toBe("on");
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
      } finally {
        h.restore();
      }
    },
    60_000,
  );
});

// Embedded EKS is held before any read or write (below); the approved walk is proved on ECS.
for (const hosting of ["ecs"] as const) {
  it.each([
    ["no trail", []],
    ["S3 only", [{ Name: "s3-only" }]],
    ["remote Region", [{ CloudWatchLogsLogGroupArn: `arn:aws:logs:us-west-2:${ACCOUNT}:log-group:/private:*` }]],
    ["remote account", [{ CloudWatchLogsLogGroupArn: "arn:aws:logs:eu-central-1:444455556666:log-group:/private:*" }]],
  ] as const)(`confirms both Pager routes on one approved ${hosting} install with %s`, async (_, trails) => {
    const h = goAccount(false, false, undefined, hosting, trails);
    try {
      const drawn = await h.run({ tty: true });
      expect(drawn.code, drawn.errors).toBe(0);
      const hash = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
      assert(hash);
      const admin = await h.run({ sha: hash });
      expect(admin.code, `${admin.text}\n${admin.errors}`).toBe(GO_RESUME_EXIT);
      const rest = await h.run({ sha: hash, installer: true });
      expect(rest.code, rest.errors).toBe(0);
      expect(drawn.text.replace(/\s+/g, " ")).toMatch(
        /TrailLogGroupName = aws\/wardensec-no-trail — No trail was found configured to deliver to CloudWatch Logs/,
      );
      expect(rest.asked).toEqual([]);
      expect(rest.text).toContain("wardensec-pager-global: 1 confirmed email subscription");
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.PagerEmail).toBe("you@example.com");
      expect(h.changed.get(STACK_NAMES.hubGlobal)?.params.PagerEndpoint).toBe("you@example.com");
      expect(h.changed.get(STACK_NAMES.hub)?.params).toMatchObject({
        TrailLogGroupName: "aws/wardensec-no-trail",
        TrailLogGroupInAccount: "false",
      });
    } finally {
      h.restore();
    }
  });
}

describe("the early read on an approved ECS install", () => {
  it("logs an unavailable early count and shows the count when available on resume", async () => {
    const h = goAccount(false, false, undefined, "ecs", []);
    try {
      const drawn = await h.run({ tty: true });
      expect(drawn.code, drawn.errors).toBe(0);
      const hash = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
      assert(hash);
      const admin = await h.run({ sha: hash });
      expect(admin.code, `${admin.text}\n${admin.errors}`).toBe(GO_RESUME_EXIT);
      const rest = await h.run({ sha: hash, installer: true, view: "compact" });
      expect(rest.code, rest.errors + rest.text.slice(-7000)).toBe(0);
      const text = rest.text.replace(/\s+/g, " ");
      expect(text).not.toContain("First read-only check:");
      const log = readFileSync(join(h.root, `run-${hash.slice(0, 24)}.log`), "utf8");
      expect(log).toContain("First read-only check: not available this early in setup");
      expect(log).not.toContain("no security check has run yet");
      expect(log.indexOf("First read-only check:")).toBeLessThan(log.lastIndexOf("Start Warden on Fargate"));
      // Compact output keeps its line budget with the early lines in it.
      expect(
        rest.text
          .replace(/\r[^\n]*?(?=\r|\n)/g, "")
          .trim()
          .split("\n").length,
      ).toBeLessThanOrEqual(40);
      // The workload did start, and only after the hub existed for the early read.
      expect(
        h.changed.get(STACK_NAMES.runtime)?.params.Workload ??
          h.estate.stacks.get(STACK_NAMES.runtime)?.parameters.Workload,
      ).toBe("on");
      // A resumed run over the finished install reads the security rows for real (the front door exists),
      // so its early line carries a known count: a forced unread count would fail here.
      const again = await h.run({ sha: hash, installer: true, view: "compact" });
      expect(again.code, again.errors + again.text.slice(-7000)).toBe(0);
      const againText = again.text.replace(/\s+/g, " ");
      expect(againText).toMatch(/First read-only check: \d+ of \d+ security checks found a problem\./);
      expect(againText).not.toContain("not available this early in setup");
      expect(againText).not.toContain("Sign in with it once setup prints");
    } finally {
      h.restore();
    }
  });
});

describe("the template warm on a release-backed ECS install", () => {
  it("reads each warmed deployment template once and still submits stacks serially in plan order", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], {
      dns: "elsewhere",
      protected: true,
      wholeWalk: true,
      countSettles: true,
    });
    try {
      for (const [act, installer] of [
        ["A02", false],
        ["A03", true],
      ] as const) {
        const shown = await h.run({ step: "show", act, installer });
        expect(shown.code, shown.errors).toBe(0);
        const sha = /--plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1];
        assert(sha);
        const done = await h.run({ step: "do", act, installer, sha });
        expect(done.code, done.errors).toBe(0);
      }
      const plan = await h.run({ tty: true });
      expect(plan.code, plan.errors).toBe(0);
      const before = h.approvedSource.calls.length;
      const submissionsBefore = h.estate.aws.calls.filter(({ action }) => action === "CreateChangeSet").length;
      const rest = await h.run({ sha: hashOf(plan.text), installer: true, approvedBootstrap: true });
      expect(rest.code, rest.errors + rest.text.slice(-7000)).toBe(0);
      // The warm filled the one template cache the step itself then reused: no deployment template is
      // HeadObject-read twice in this run, and the hub's template was read exactly once in total.
      const reads = h.approvedSource.calls
        .slice(before)
        .filter(({ action, input }) => action === "HeadObject" && String(input.Key).startsWith("templates/"))
        .map(({ input }) => String(input.Key));
      const counts = new Map<string, number>();
      for (const key of reads) counts.set(key, (counts.get(key) ?? 0) + 1);
      const hubReads = [...counts.entries()].filter(([key]) => key.includes("templates/wardensec-hub/"));
      expect(hubReads).toEqual([expect.arrayContaining([expect.any(String), 1])]);
      // A template shared by two acts (the runtime's, the gate's, the edge's) reads once per act at most.
      expect(
        [...counts.values()].every((n) => n >= 1 && n <= 2),
        JSON.stringify([...counts.entries()]),
      ).toBe(true);
      // The hub's one read landed during the network act, before this run's first scoped submission role:
      // the warm during the previous act, not a read at the hub's own turn.
      const seq = h.approvedSource.calls.slice(before);
      const hubReadAt = seq.findIndex(
        ({ action, input }) => action === "HeadObject" && String(input.Key).includes("templates/wardensec-hub/"),
      );
      const firstScopeAt = seq.findIndex(({ action }) => action === "AssumeRole");
      expect(hubReadAt).toBeGreaterThanOrEqual(0);
      expect(hubReadAt).toBeLessThan(firstScopeAt);
      // Submissions in this run stayed in stack order, one change set at a time per stack.
      const submissions = h.estate.aws.calls
        .filter(({ action }) => action === "CreateChangeSet")
        .slice(submissionsBefore)
        .map(({ input }) => requestedStackName(input as never));
      expect(submissions.length).toBeGreaterThan(3);
      expect(rest.text).toContain("First read-only check:");
    } finally {
      h.restore();
    }
  });
});
