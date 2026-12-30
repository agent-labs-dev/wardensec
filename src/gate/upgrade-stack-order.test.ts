// The order in which the gate moves the stacks of one upgrade.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { lineStdout } from "../obs/line.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { edgeName, gateName, hubName, next, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";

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

// The gate sends the stacks in the order of the signed plan, and keeps the ECS stack for the end. Every plan below is
// for the same release and the same install, made by the real setup code. The new gate should come first: then the new
// code carries out the rest of the upgrade, and a gate that fails leaves every other stack untouched.
it("is the same in every plan, with the gate first", async () => {
  const u = upgradeWorld();
  await u.settle();
  const orders = new Map<string, number>();
  for (let i = 0; i < 24; i++) {
    const plan = await u.review(u.release);
    const order =
      plan?.intents
        .map(({ target }) => target.name)
        .filter((name) => name !== runtimeName)
        .join(", ") ?? "none";
    orders.set(order, (orders.get(order) ?? 0) + 1);
  }
  expect(Object.fromEntries(orders)).toEqual({ [`${gateName}, ${hubName}`]: 24 });
}, 240_000);

it.each([0, 437])("updates the edge stack after the hub when the clock reads %i ms past a second", async (offsetMs) => {
  const u = upgradeWorld(next, { edge: true, offsetMs });
  await u.settle();
  const plan = await u.review(u.release);
  const stacks = plan?.intents.map(({ target }) => target.name).filter((name) => name !== runtimeName);
  expect(stacks).toEqual([gateName, hubName, edgeName]);
  u.publish(plan as NonNullable<typeof plan>, u.release);
  u.adopt(plan);
  await u.ring(12);
  expect(u.sent.map(({ stack, answer }) => `${stack} ${answer}`)).toEqual([
    `${gateName} sent`,
    `${hubName} sent`,
    `${edgeName} sent`,
    `${runtimeName} sent`,
  ]);
  const release = u.release.m.release;
  expect(u.running()).toEqual({
    [gateName]: release,
    [hubName]: release,
    [edgeName]: release,
    [runtimeName]: release,
  });
  expect(await u.call({ op: "runtime" }, u.at())).toMatchObject({ settled_sha256: u.release.sha, health: "ok" });
});
