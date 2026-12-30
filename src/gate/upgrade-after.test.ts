// What a finished ECS upgrade leaves behind: the way back, the hold on an unhealthy console, and the rules form.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { lineStdout } from "../obs/line.js";
import { headUpgradePort } from "../setup/gate-client.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { gateName, hubName, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});
// Each case plays some hours of the gate's timer.
vi.setConfig({ testTimeout: 240_000 });
beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

const OLD = { [hubName]: "v1.4.2", [gateName]: "v1.4.2", [runtimeName]: "v1.4.2" };
const NEW = { [hubName]: "v1.4.3", [gateName]: "v1.4.3", [runtimeName]: "v1.4.3" };

/** The approver signed, the wait passed, and the gate moved every stack. */
async function upgraded(prepare: (u: ReturnType<typeof upgradeWorld>) => void = () => undefined) {
  const u = upgradeWorld();
  await u.settle();
  prepare(u);
  const review = await u.reviewInOrder(u.release, [hubName, gateName]);
  u.publish(review, u.release);
  u.adopt(review);
  await u.ring(4);
  expect(u.running(), JSON.stringify(u.sent)).toEqual(NEW);
  const runtime = async () => (await u.call({ op: "runtime" }, u.at())) as { settled_sha256?: string | null };
  return { ...u, plan: review, runtime };
}

/** The release is signed, its wait has passed, and the gate moved only itself or nothing. It yields after its own update. */
async function unfinished(moved: "nothing" | "the first stack") {
  const u = upgradeWorld();
  await u.settle();
  const review = await u.reviewInOrder(u.release, [gateName, hubName]);
  u.publish(review, u.release);
  const first = u.adopt(review);
  if (moved === "the first stack") {
    await u.ring(1);
    expect(u.running()).toEqual({ ...OLD, [gateName]: "v1.4.3" });
  }
  return { ...u, plan: review, first };
}

describe("a second signature before the upgrade finished", () => {
  it.each([
    ["the same plan", "nothing"],
    ["the same plan", "the first stack"],
    ["no plan", "nothing"],
    ["no plan", "the first stack"],
  ] as const)("finishes the upgrade when it names %s and %s has moved", async (names, moved) => {
    const u = await unfinished(moved);
    const before = u.sent.length;
    const again = u.adopt(names === "no plan" ? null : u.plan);
    await u.ring(8);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(NEW);
    // The applier takes the newest approval that names the plan, and each stack moves once.
    const carried = names === "no plan" ? u.first : again;
    const after = u.sent.slice(before);
    expect(new Set(after.map(({ approval }) => approval))).toEqual(new Set([carried]));
    expect(after.map(({ answer }) => answer)).not.toContain("APPLIER_APPROVAL_MISSING");
    const sentStacks = u.sent.filter(({ answer }) => answer === "sent").map(({ stack }) => stack);
    expect(sentStacks).toEqual([gateName, hubName, runtimeName]);
    expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: u.release.sha, health: "ok" });
  });
});

describe("after a finished ECS upgrade", () => {
  it("control: a signed plan for the previous release returns every stack", async () => {
    const u = await upgraded();
    const back = await u.review(u.w.rel);
    if (back === null) throw new Error("no plan for the previous release");
    u.publish(back, u.w.rel);
    u.adopt(back, u.w.rel);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(OLD);
    expect(await u.runtime()).toMatchObject({ settled_sha256: u.w.rel.sha, health: "ok" });
  });

  // The older release decides from its own stack on. A console stack that rolls back later is its work, and a plan signed
  // again does not take that work back.
  it("holds no return whose install service has moved, also under a second approval of the same plan", async () => {
    const u = await upgraded();
    const back = await u.review(u.w.rel);
    if (back === null) throw new Error("no plan for the previous release");
    u.publish(back, u.w.rel);
    const first = u.adopt(back, u.w.rel);
    await u.ring(1);
    expect(u.sent.at(-1)).toMatchObject({ stack: gateName, approval: first, answer: "sent" });
    const runtime = u.w.stacks.get(runtimeName);
    if (runtime === undefined) throw new Error("no console stack");
    runtime.status = "UPDATE_ROLLBACK_COMPLETE";
    const again = u.adopt(back, u.w.rel);
    // It is one return, however many approvals name it, and both commands of `warden rollback` say so.
    const plan = () => u.call({ op: "rollback", release_sha256: u.w.rel.sha, phase: "plan" }, u.at());
    const planned = { ok: true, op: "rollback", release: { release_sha256: u.w.rel.sha, version: "v1.4.2", seq: 15 } };
    expect(await plan()).toMatchObject(planned);
    const journal = await u.ring(1);
    expect(journal?.refusals.map(({ code }) => code)).not.toContain("GATE_STACK_STUCK");
    expect(u.sent.map(({ stack, approval }) => [stack, approval])).toContainEqual([hubName, again]);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(OLD);
    expect(await plan()).toMatchObject(planned);
    const port = headUpgradePort((request) => u.call(request, u.at()));
    expect(await port.readback(u.w.rel.sha)).toBe(true);
  });

  it("control: `warden rollback` before that signature is refused and leaves no plan to sign", async () => {
    const u = await upgraded();
    const answer = await u.call({ op: "rollback", release_sha256: u.w.rel.sha, phase: "plan" }, u.at());
    expect(answer).toMatchObject({ ok: false, refusals: [{ code: "GATE_NEEDS_ADOPTION" }] });
    expect(u.w.release.objects.some(({ key }) => key.startsWith(`stock/deployment-review/${u.w.rel.sha}/`))).toBe(
      false,
    );
  });

  it("control: the hold ends when the new console answers again", async () => {
    const u = await upgraded((w) => w.breakNewRelease());
    await u.ring(8);
    expect(await u.runtime()).toMatchObject({ settled_sha256: null });
    u.heal();
    await u.ring(2);
    expect(await u.runtime()).toMatchObject({ settled_sha256: u.release.sha, health: "ok" });
  });

  // After an upgrade the Version page asks for a second signature when the release has new ledger rules or changed
  // trust files. It signs release.adopt again for the release that already runs. An earlier console adds the plan
  // of the finished upgrade to that record, and this one leaves it out. Neither form may undo the finished upgrade.
  it.each([
    ["with the finished plan, as an earlier console signs it", true],
    ["without a plan", false],
  ])("stays verified after a second signature for the same release, %s", async (_how, planned) => {
    const u = await upgraded();
    await u.ring(4);
    expect(await u.runtime()).toMatchObject({ settled_sha256: u.release.sha });
    const before = u.sent.length;
    u.adopt(planned ? u.plan : null);
    await u.ring(10);
    const answers = u.sent.slice(before).map(({ stack, answer }) => `${stack} ${answer}`);
    const closed = await headUpgradePort((request) => u.call(request, u.at())).verifiedStateChange?.(u.release.sha);
    const { settled_sha256 } = await u.runtime();
    // `closed` is what makes `warden upgrade` say that the approval is closed and that a repair must be signed.
    expect({ answers, closed, settled_sha256 }).toEqual({ answers: [], closed: false, settled_sha256: u.release.sha });
  });
});
