// A stack update that CloudFormation rolls back in the middle of the first ECS upgrade.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { lineStdout } from "../obs/line.js";
import { headUpgradePort } from "../setup/gate-client.js";
import { verifySignedDeployment } from "../setup/upgrade.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { gateName, hubName, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";
import { INSTALL, REGION } from "./__fixtures__/head-world.js";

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

const NEW = { [hubName]: "v1.4.3", [gateName]: "v1.4.3", [runtimeName]: "v1.4.3" };

/**
 * `warden upgrade --to V` run again after the signature took effect. This is the real setup code: it asks the gate
 * what happened, shows the repair card, and publishes the review that the card asked for. The person answers yes.
 */
async function rerunUpgrade(u: ReturnType<typeof upgradeWorld>) {
  const printed: string[] = [];
  let clock = 0;
  let review: Awaited<ReturnType<typeof u.review>> = null;
  await verifySignedDeployment({
    held: {
      present: () => Promise.resolve(false),
      offerIndex: () => Promise.resolve({ ok: true }),
      failedStack: (target) => Promise.resolve({ ...target, reason: "A resource failed." }),
      publish: async (repair) => {
        review = await u.review(u.release, repair);
        if (review === null) return { ok: false, cause: "no review" };
        u.publish(review, u.release, true);
        return { ok: true };
      },
    },
    offerReleaseIndex: () => Promise.resolve(null),
    management: undefined,
    gate: {
      port: headUpgradePort((request) => u.call(request, u.at())),
      target: {
        release_sha256: u.release.sha,
        version: u.release.m.release,
        seq: u.release.m.seq,
        rollback_floor: u.release.m.rollback_floor,
      },
      consoleLink: () => "",
    },
    io: {
      out: (lines) => printed.push(...lines),
      approve: (card) => {
        printed.push(...card);
        return Promise.resolve(true);
      },
      consoleLink: () => "",
      now: () => clock,
      sleep: (ms) => {
        clock += ms;
        return Promise.resolve();
      },
    },
    planOnly: false,
    reads: { call: () => Promise.reject(new Error("not used here")) },
    at: { region: REGION, installId: INSTALL },
    pinInstaller: () => undefined,
  });
  return { printed, review: review as Awaited<ReturnType<typeof u.review>> };
}

describe("an ECS upgrade of the hub, gate and runtime stacks", () => {
  it.each([
    [hubName, gateName],
    [gateName, hubName],
  ])("control: completes when nothing fails (%s first)", async (...order) => {
    const u = upgradeWorld();
    await u.settle();
    const review = await u.reviewInOrder(u.release, order);
    u.publish(review, u.release);
    u.adopt(review);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(NEW);
    expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: u.release.sha, health: "ok" });
  });

  // An approver signs a setting that changes the hub while the adoption waits (24 hours with one approver).
  // The plan is then stale. The applier closes the whole approval, and no stack moves.
  it("control: a plan that became stale is finished by the documented repair", async () => {
    const u = upgradeWorld();
    await u.settle();
    const review = await u.reviewInOrder(u.release, [hubName, gateName]);
    u.publish(review, u.release);
    const hub = u.w.stacks.get(hubName);
    if (hub === undefined) throw new Error("no hub");
    hub.params = { ...hub.params, RegionalAuditOptOut: "eu-west-3" };
    u.adopt(review);
    await u.ring(6);
    expect(u.sent.map(({ stack, answer }) => `${stack} ${answer}`)).toEqual([`${hubName} APPLIER_STATE_CHANGED`]);
    expect(u.running()).toEqual({ [hubName]: "v1.4.2", [gateName]: "v1.4.2", [runtimeName]: "v1.4.2" });
    const again = await rerunUpgrade(u);
    expect(again.printed.join(" ")).toContain("choose Review repair");
    if (again.review === null) throw new Error("no repair review");
    u.adopt(again.review);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(NEW);
  });

  // As above, but the setting goes back, and an earlier console signs the same plan again. The first approval is
  // closed. The new one must run, and not stay tied to the closed one.
  it("runs the same plan signed again when the first approval was closed before any stack moved", async () => {
    const u = upgradeWorld();
    await u.settle();
    const review = await u.reviewInOrder(u.release, [hubName, gateName]);
    u.publish(review, u.release);
    const hub = u.w.stacks.get(hubName);
    if (hub === undefined) throw new Error("no hub");
    const params = hub.params;
    hub.params = { ...params, RegionalAuditOptOut: "eu-west-3" };
    const closed = u.adopt(review);
    await u.ring(6);
    expect(u.sent).toEqual([{ stack: hubName, approval: closed, answer: "APPLIER_STATE_CHANGED" }]);
    hub.params = params;
    const again = u.adopt(review);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(NEW);
    expect(new Set(u.sent.slice(1).map(({ approval }) => approval))).toEqual(new Set([again]));
    expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: u.release.sha });
  });

  // `failed` is the stack whose update CloudFormation rolls back once. Its next update would succeed.
  // Everything after that is the documented repair: run `warden upgrade` again, approve the repair,
  // sign it in Install, Version, and wait two hours. The test repeats this three times.
  it.each([
    { order: [hubName, gateName], failed: hubName },
    { order: [gateName, hubName], failed: hubName },
    { order: [gateName, hubName], failed: gateName },
    { order: [hubName, gateName], failed: gateName },
    { order: [hubName, gateName], failed: runtimeName },
  ])("finishes after the documented repair when $failed rolls back (order $order)", async ({ order, failed }) => {
    const u = upgradeWorld();
    await u.settle();
    const review = await u.reviewInOrder(u.release, order);
    u.publish(review, u.release);
    u.adopt(review);
    u.rollBackNext(failed);
    await u.ring(6);
    const story: unknown[] = [u.sent.map(({ stack, answer }) => `${stack} ${answer}`), u.running()];
    for (let i = 0; i < 3; i++) {
      const again = await rerunUpgrade(u);
      const before = u.sent.length;
      if (again.review !== null) u.adopt(again.review);
      await u.ring(24);
      story.push({
        printed: again.printed,
        signed: again.review?.intents.map((intent) => intent.target.name),
        sent: u.sent.slice(before).map(({ stack, answer }) => `${stack} ${answer}`),
        running: u.running(),
      });
    }
    expect(u.running(), JSON.stringify(story, null, 1)).toEqual(NEW);
    expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: u.release.sha });
  });

  // The only way on when the old console hides the repair (upgrade-version-page.test.ts): a release after the new one.
  // Its plan names every stack. The console of the earlier release can sign it.
  it.each([
    { order: [hubName, gateName], failed: hubName },
    { order: [gateName, hubName], failed: hubName },
    { order: [gateName, hubName], failed: gateName },
    { order: [hubName, gateName], failed: gateName },
    { order: [hubName, gateName], failed: runtimeName },
  ])("finishes with a still newer release after $failed rolled back (order $order)", async ({ order, failed }) => {
    const u = upgradeWorld();
    await u.settle();
    const review = await u.reviewInOrder(u.release, order);
    u.publish(review, u.release);
    u.adopt(review);
    u.rollBackNext(failed);
    await u.ring(6);
    expect(u.running()).not.toEqual(NEW);
    const later = u.addLater();
    const plan = await u.review(later);
    if (plan === null) throw new Error("no plan for the later release");
    u.publish(plan, later);
    u.adopt(plan, later);
    await u.ring(12);
    const name = later.m.release;
    expect(u.running(), JSON.stringify(u.sent)).toEqual({ [hubName]: name, [gateName]: name, [runtimeName]: name });
    expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: later.sha });
  });
});
