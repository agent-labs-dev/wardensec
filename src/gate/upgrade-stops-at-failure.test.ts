import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type DeploymentIntent, readDeploymentIntent } from "../install/deployment-intent.js";
import { lineStdout } from "../obs/line.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { gateName, hubName, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";

// The install service sends the stacks of an upgrade in the order of the signed plan. A request can fail before the
// update of that stack starts: no answer, a throttled or busy applier, or an answer that leaves the attempt open. The
// pass must then stop. Without that, Defend, other Regions and member accounts move to a release that the hub does not
// run yet. The ledger, the signatures, the install service and the outcome records are the real code. AWS is replaced.

const applier = vi.hoisted(() => ({
  /** Every stack that the install service asked for, in order. */
  asked: [] as string[],
  /** The answer in place of the applier's own one. Undefined: the applier answers. */
  answer: (_stack: string): string | Error | undefined => undefined,
}));
vi.mock("../awslite/svc/lambda.js", async (load) => {
  const real = await load<typeof import("../awslite/svc/lambda.js")>();
  return {
    ...real,
    lambdaClient: (opts: Parameters<typeof real.lambdaClient>[0]) => {
      const client = real.lambdaClient(opts);
      const invoke: typeof client.invoke = (name, qualifier, payload) => {
        const ask = payload as { op?: string; intent?: string };
        if (name !== "wardensec-applier" || ask.op !== "apply") return client.invoke(name, qualifier, payload);
        const stack = (readDeploymentIntent(String(ask.intent)) as DeploymentIntent).target.name;
        applier.asked.push(stack);
        const answer = applier.answer(stack);
        if (answer instanceof Error) return Promise.reject(answer);
        return answer === undefined ? client.invoke(name, qualifier, payload) : Promise.resolve(answer);
      };
      return { ...client, invoke };
    },
  };
});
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

vi.setConfig({ testTimeout: 240_000 });
beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
  applier.asked.length = 0;
  applier.answer = () => undefined;
});
afterEach(() => vi.restoreAllMocks());

const code = (name: string) => JSON.stringify({ ok: false, code: name });

it.each([
  ["gets no answer", new Error("socket closed")],
  ["finds the applier busy", code("APPLIER_BUSY")],
  ["leaves the attempt open", code("APPLIER_ATTEMPT_UNSETTLED")],
  ["cannot read its evidence", code("APPLIER_EVIDENCE_UNREAD")],
  ["is refused before the update", code("APPLIER_WINDOW_REFUSED")],
])("sends no later stack in a pass whose hub request %s", async (_what, failure) => {
  const u = upgradeWorld();
  await u.settle();
  const review = await u.reviewInOrder(u.release, [hubName, gateName]);
  u.publish(review, u.release);
  u.adopt(review);
  applier.answer = (stack) => (stack === hubName ? failure : undefined);
  const old = u.running();
  await u.ring(5);
  // Every pass asks again for the hub, and for nothing after it.
  expect(applier.asked.length).toBeGreaterThan(1);
  expect(new Set(applier.asked)).toEqual(new Set([hubName]));
  expect(u.running()).toEqual(old);

  // The failure ends. The same approval then finishes in the signed order.
  applier.answer = () => undefined;
  applier.asked.length = 0;
  await u.ring(12);
  expect([...new Set(applier.asked)]).toEqual([hubName, gateName, runtimeName]);
  expect(u.running()).toEqual({ [hubName]: "v1.4.3", [gateName]: "v1.4.3", [runtimeName]: "v1.4.3" });
});
