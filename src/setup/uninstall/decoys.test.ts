import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { uninstallWindowEstate } from "../../install/__fixtures__/uninstall-window.js";
import type { AwsCaller } from "../../install/aws-call.js";
import { WindowSettling } from "../../install/deploy-window.js";
import {
  INITIAL_EMBERS_DESCRIPTION,
  registryState,
  resetRegistryCommand,
  resetToken,
  restoreRegistryCommand,
} from "../../install/embers.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { decoyGuard } from "./decoys.js";
import { executeUninstall } from "./execute.js";

// The uninstall's check of the decoy registry, whose value nobody but the scanner may read. The answers are Secrets
// Manager's own metadata; the signed registration is the only source of a count.

const scope = { account: "111111111111", partition: "aws", region: "eu-west-1", install: "q2r3s4t5" };
const PATH = "wardensec/q2r3s4t5/embers";
const LABELS = { access_key: "IAM access key", role: "IAM role", secret: "Secrets Manager secret" } as const;
const HUB = "arn:aws:cloudformation:eu-west-1:111111111111:stack/wardensec-hub/00000000-0000-0000-0000-000000000001";
const DELETED = 1793000000;

type Answer = Readonly<Record<string, unknown>> | "denied" | "missing" | "throttled";
const recorded = { VersionIdsToStages: { seed: ["AWSPREVIOUS"], v1: ["AWSCURRENT"] } };
const initial = { Description: INITIAL_EMBERS_DESCRIPTION, VersionIdsToStages: { seed: ["AWSCURRENT"] } };

function signed(...kinds: (keyof typeof LABELS)[]): FoldState {
  const embers = kinds.map((kind, i) => ({ kind, h: String(i + 1).repeat(64), type_label: LABELS[kind] }));
  const policy = kinds.length === 0 ? {} : { "assets.embers": { salt: "ab".repeat(32), embers, count: embers.length } };
  return { policy } as unknown as FoldState;
}

function guard(answer: () => Answer, hubStatus: () => string = () => "UPDATE_COMPLETE") {
  const printed: string[] = [];
  const faults = new Set<string>();
  const reads: unknown[] = [];
  const codes = {
    denied: "AccessDeniedException",
    missing: "ResourceNotFoundException",
    throttled: "ThrottlingException",
  };
  const g = decoyGuard(
    {
      print: (lines) => void printed.push(...lines),
      sleep: () => Promise.resolve(),
      transport: (request) => {
        expect(request.headers["x-amz-target"]).toBe("secretsmanager.DescribeSecret");
        reads.push(JSON.parse(request.body.toString()));
        const a = answer();
        return Promise.resolve(typeof a === "string" ? jsonAnswer({ __type: codes[a] }, 400) : jsonAnswer(a));
      },
    } as Parameters<typeof decoyGuard>[0],
    () => Promise.resolve({ accessKeyId: "x", secretAccessKey: "y", sessionToken: "z" }),
    scope,
    faults,
    () => Promise.resolve({ exit: 1, code: "UNINSTALL_NOT_READ" }),
    {
      async call(_service, _action, input, output) {
        await Promise.resolve();
        expect(input).toEqual({ StackName: HUB });
        const Parameters = [{ ParameterKey: "InstallId", ParameterValue: scope.install }];
        const stack = { StackId: HUB, StackName: "wardensec-hub", StackStatus: hubStatus(), Parameters };
        return output.parse({ Stacks: [stack] });
      },
    } satisfies AwsCaller,
    HUB,
  );
  return { ...g, faults, reads, text: () => printed.join("\n") };
}

describe("the decoy check before an uninstall", () => {
  it("counts the decoys from the signed registration and prints the way out", async () => {
    const g = guard(() => recorded);
    expect(await g.refusal(signed("access_key", "role", "secret"))).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
    expect(g.reads).toEqual([{ SecretId: PATH }]);
    expect(g.text()).toContain("DECOYS  3 registered decoys: 1 IAM access key, 1 IAM role, 1 Secrets Manager secret.");
    expect(g.text()).toContain("Nothing was removed in this run.");
    expect(g.text()).toContain(
      `aws secretsmanager put-secret-value --region eu-west-1 --secret-id ${PATH} --secret-string '{"v":1,"embers":[]}' --client-request-token ${resetToken(PATH, "v1")}`,
    );
    const one = guard(() => recorded);
    await one.refusal(signed("role"));
    expect(one.text()).toContain("DECOYS  1 registered decoy: 1 IAM role.");
  });

  it("reads the registry's state and prints the reset as the creation command does", async () => {
    const first = createHash("sha256").update(`embers:${PATH}`).digest("hex");
    const own = INITIAL_EMBERS_DESCRIPTION;
    const live: { Description?: string; VersionIdsToStages?: Record<string, string[]> }[] = [
      {},
      { Description: own, VersionIdsToStages: {} },
      { Description: own, VersionIdsToStages: { a: ["AWSCURRENT"], b: ["AWSCURRENT"] } },
      { Description: own, VersionIdsToStages: { a: ["AWSCURRENT"] } },
      { Description: own, VersionIdsToStages: { a: ["AWSCURRENT", "custom"] } },
      { Description: own, VersionIdsToStages: { [first]: ["AWSCURRENT"] } },
      { Description: "another", VersionIdsToStages: { a: ["AWSCURRENT"] } },
      { VersionIdsToStages: { a: ["AWSCURRENT"] } },
      { Description: own, VersionIdsToStages: { a: ["AWSPREVIOUS"], b: ["AWSCURRENT"] } },
      { Description: own, VersionIdsToStages: { a: ["AWSPREVIOUS"], [resetToken(PATH, "a")]: ["AWSCURRENT"] } },
      { Description: own, VersionIdsToStages: { b: ["AWSPREVIOUS"], [resetToken(PATH, "a")]: ["AWSCURRENT"] } },
      { VersionIdsToStages: { [resetToken(PATH, "a")]: ["AWSCURRENT"] } },
    ];
    const cases = [...live, ...live.map((metadata) => ({ ...metadata, DeletedDate: DELETED }))];
    const seen = new Set<string>();
    for (const metadata of cases) {
      const state = registryState(PATH, metadata);
      seen.add(state.is);
      const g = guard(() => metadata);
      const ended = await g.refusal(signed());
      const code = {
        initial: undefined,
        reset: undefined,
        recorded: "UNINSTALL_REFUSED",
        deleting: "UNINSTALL_REFUSED",
        unread: "UNINSTALL_NOT_READ",
      };
      expect(ended?.code, JSON.stringify(metadata)).toBe(code[state.is]);
      if (state.is === "recorded") expect(g.text()).toContain(resetRegistryCommand("eu-west-1", PATH, state.version));
      if (state.is === "deleting") expect(g.text()).toContain(restoreRegistryCommand("eu-west-1", PATH));
      expect(state.is === "deleting", JSON.stringify(metadata)).toBe("DeletedDate" in metadata);
    }
    expect([...seen].sort()).toEqual(["deleting", "initial", "recorded", "reset", "unread"]);
  });

  it("prints no number when nothing signed says how many there are", async () => {
    for (const state of [signed(), { policy: { "assets.embers": { count: 3 } } } as unknown as FoldState]) {
      const g = guard(() => recorded);
      expect(await g.refusal(state)).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
      expect(g.text()).toContain(
        "This install's decoy registry has been written to, and Warden cannot read how many decoys it lists.",
      );
      expect(g.text()).not.toMatch(/\d+ (?:registered )?decoys?\b/);
    }
  });

  it("stops as not read when the registry cannot be read, and never says it is empty", async () => {
    for (const answer of ["denied", "throttled", {}, { VersionIdsToStages: { seed: ["AWSPREVIOUS"] } }] as const) {
      const g = guard(() => answer);
      expect(await g.refusal(signed())).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
      expect([...g.faults].join("\n")).toContain(`The decoy registry ${PATH} could not be read`);
      expect(g.text()).toBe("");
      expect(await g.beforeRetirement(signed())).toMatchObject({ ok: false, code: "DecoysUnread" });
    }
  });

  it("reads again after a throttled answer", async () => {
    let first = true;
    const g = guard(() => {
      if (!first) return initial;
      first = false;
      return "throttled";
    });
    expect(await g.refusal(signed())).toBeNull();
    expect(g.reads).toHaveLength(2);
  });

  it("goes on once the printed command has run", async () => {
    let answer: Answer = recorded;
    const g = guard(() => answer);
    await g.refusal(signed("role"));
    const token = / --client-request-token ([0-9a-f]{64})$/m.exec(g.text())?.[1] ?? "";
    answer = { VersionIdsToStages: { v1: ["AWSPREVIOUS"], [token]: ["AWSCURRENT"] } };
    const after = guard(() => answer);
    expect(await after.refusal(signed())).toBeNull();
    expect(await after.beforeRetirement(signed())).toBeNull();
    expect(after.text()).toBe("");
  });

  it("goes on when the registry holds nothing, and names a registration still in force once", async () => {
    for (const answer of [initial, "missing"] as const) {
      const silent = guard(() => answer);
      expect(await silent.refusal(signed())).toBeNull();
      expect(silent.text()).toBe("");
      const named = guard(() => answer);
      expect(await named.refusal(signed("access_key", "role"))).toBeNull();
      expect(await named.beforeRetirement(signed("access_key", "role"))).toBeNull();
      expect(named.text().match(/^DECOYS/gm)).toHaveLength(1);
      expect(named.text()).toContain("2 registered decoys: 1 IAM access key, 1 IAM role");
    }
  });

  it("prints the same steps in a preview without refusing it", async () => {
    const g = guard(() => recorded);
    await g.preview(signed("role"));
    expect(g.text()).toContain("DECOYS  1 registered decoy: 1 IAM role.");
    expect(g.text()).toContain("before you sign the removal");
    expect(g.text()).not.toContain("Nothing was removed");
    const unread = guard(() => "denied");
    await unread.preview(signed());
    expect(unread.text()).toContain(`The decoy registry ${PATH} could not be read`);
  });

  it("stops while the registry is scheduled for deletion, and prints how to restore it or when to wait", async () => {
    for (const metadata of [recorded, initial]) {
      const g = guard(() => ({ ...metadata, DeletedDate: DELETED }));
      expect(await g.refusal(signed("role"))).toEqual({ exit: 1, code: "UNINSTALL_REFUSED" });
      expect(g.text()).toContain(`The decoy registry ${PATH} is scheduled for deletion in Secrets Manager.`);
      expect(g.text()).toContain("still in force for 1 registered decoy: 1 IAM role.");
      expect(g.text()).toContain("Nothing was removed in this run.");
      expect(g.text()).toContain(`aws secretsmanager restore-secret --region eu-west-1 --secret-id ${PATH}`);
      expect(g.text()).toContain("you can instead wait until AWS finishes deleting the registry");
      expect(g.text()).not.toContain("put-secret-value");
      expect(await g.beforeRetirement(signed())).toMatchObject({ ok: false, code: "DecoysDeleting" });
      const preview = guard(() => ({ ...metadata, DeletedDate: DELETED }));
      await preview.preview(signed());
      expect(preview.text()).toContain("before you sign the removal");
      expect(preview.text()).toContain("restore-secret");
    }
  });

  it("reads the registry before every request to delete the stacks", async () => {
    let answer: Answer = recorded;
    const g = guard(() => answer);
    const held = await g.beforeRetirement(signed("role"));
    expect(held).toMatchObject({ ok: false, code: "DecoysRecorded" });
    expect(held?.detail).toContain("The hub was not removed.");
    expect(held?.detail).not.toContain("Nothing was removed");
    answer = initial;
    expect(await g.beforeRetirement(signed("role"))).toBeNull();
    answer = recorded;
    expect(await g.beforeRetirement(signed("role"))).toMatchObject({ code: "DecoysRecorded" });
    expect(g.reads).toHaveLength(3);
  });

  it("holds nothing once the hub's own delete has started, and holds after that delete failed", async () => {
    for (const [status, code] of [
      ["DELETE_IN_PROGRESS", undefined],
      ["DELETE_COMPLETE", undefined],
      ["DELETE_FAILED", "DecoysRecorded"],
      ["CREATE_COMPLETE", "DecoysRecorded"],
    ] as const) {
      const g = guard(
        () => recorded,
        () => status,
      );
      expect((await g.beforeRetirement(signed()))?.code, status).toBe(code);
    }
    const unread = guard(
      () => recorded,
      () => {
        throw new Error("denied");
      },
    );
    expect(await unread.beforeRetirement(signed())).toMatchObject({ code: "DecoysRecorded" });
  });

  it.each([
    ["recorded", recorded, "DecoysRecorded"],
    ["scheduled for deletion", { ...initial, DeletedDate: DELETED }, "DecoysDeleting"],
    ["still empty", initial, null],
  ] as const)("asks again after a deferred request, with the registry then %s", async (_, later, code) => {
    const name = "wardensec-defend";
    const inv = inventory({ chart: false, ecs: true });
    const estate = uninstallWindowEstate({ [name]: { status: "CREATE_COMPLETE" } }, { inventory: inv });
    const plan = uninstallPlan({
      inventory: inv,
      defend: { on: false, live_items: 0 },
      stack_targets: estate.targets,
    });
    const steps = plan.steps
      .filter((s) => s.target === name && s.action === "delete_stack")
      .map((s, i) => ({ ...s, n: i + 1 }));
    expect(steps).toHaveLength(1);
    let now = Date.UTC(2026, 9, 22, 9);
    const retryAt = now + 20 * 60_000;
    let answer: Answer = initial;
    let settles = 0;
    const requests: string[] = [];
    const g = guard(() => answer);
    const real = estate.ports({
      decommissionRef: "a".repeat(64),
      beforeRetirement: () => g.beforeRetirement(signed()),
      settleRetirement() {
        settles++;
        return settles === 1 ? Promise.reject(new WindowSettling(retryAt)) : Promise.resolve();
      },
      retire(request) {
        requests.push(request.step);
        return Promise.resolve({ ok: false, code: "RETIRE_DELETE_FAILED", step: "stacks" });
      },
    });
    const result = await executeUninstall(
      {
        run: real.run,
        stackOutcomes: real.stackOutcomes,
        groupedStacks: [name],
        writeProgress: () => Promise.resolve(),
        mail: () => Promise.resolve(true),
        tagSearch: () => Promise.resolve([]),
        askMs: 930_000,
        now: () => now,
        removalEndsAt: () => retryAt + 86_400_000,
        sleep(ms) {
          // Decoys are made, or the registry is deleted, while the removal waits for its deployment window.
          answer = later;
          now += ms;
          return Promise.resolve();
        },
      },
      {
        plan: { ...plan, steps },
        inventory: inv,
        uninstall_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
        decommission_in_force: true,
        approved: true,
      },
    );
    expect(settles).toBe(2);
    expect(result).toMatchObject({ ok: false, code: "UNINSTALL_STEP_FAILED" });
    expect(requests).toEqual(code === null ? ["stacks"] : []);
    expect(estate.seen).toEqual([]);
    if (code === null) return;
    expect(result.progress?.steps[0]).toMatchObject({ status: "failed", code });
    expect(result.lines.join("\n")).toContain("The hub was not removed.");
  });
});
