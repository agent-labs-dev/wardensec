// The order in which the install service moves the parts of one upgrade. It follows the hashes in the signed plan.
import { afterEach, expect, it, vi } from "vitest";
import { STACK_NAMES } from "../install/contract.js";
import { bindAccountRole, type DeploymentIntent, intentAccountRole } from "../install/deployment-intent.js";
import { buildDeploymentReview } from "../install/deployment-review.js";
import { includeMemberIntents, inUpgradeOrder } from "./deployment-review.js";

const random = vi.hoisted(() => ({ repeats: false }));
vi.mock("node:crypto", async (load) => {
  const real = await load<typeof import("node:crypto")>();
  return {
    ...real,
    randomBytes: (size: number) => (random.repeats ? Buffer.alloc(size, 0xa7) : real.randomBytes(size)),
  };
});
afterEach(() => {
  random.repeats = false;
});

const ACCOUNT = "111122223333";
const intent = (target: DeploymentIntent["target"], nonce: number): DeploymentIntent => ({
  v: 2,
  install_id: "0123456789ab",
  account: ACCOUNT,
  region: "eu-west-1",
  target,
  release_sha256: "a".repeat(64),
  template_sha256: "b".repeat(64),
  parameters: {},
  code: {},
  before_sha256: "c".repeat(64),
  nonce: nonce.toString(16).padStart(64, "0"),
});
const stack = (name: string, nonce: number) => intent({ kind: "stack", name }, nonce);
const member = (set: string, nonce: number) =>
  intent(
    { kind: "member-instances", name: STACK_NAMES.memberDefend, stackset_id: set, accounts: ["444455556666"] },
    nonce,
  );
const label = ({ target }: DeploymentIntent) => (target.kind === "stack" ? target.name : target.stackset_id);
const { gate, hub, hubGlobal, defend, runtime, edge } = STACK_NAMES;

it("moves Defend directly after the hub, and the member accounts after both, in every plan", () => {
  for (let plan = 0; plan < 24; plan++) {
    const stacks = inUpgradeOrder(
      [runtime, defend, edge, hub, hubGlobal, gate].map((name, i) =>
        bindAccountRole(stack(name, i + plan), "standalone"),
      ),
    );
    if (stacks === null) throw new Error("no plan for the stacks");
    const members = ["member-a", "member-b", "member-c"].map((set, i) => member(set, 100 + i + plan));
    const review = inUpgradeOrder(includeMemberIntents(stacks, members));
    expect(review?.intents.map(label).slice(0, 4)).toEqual([gate, hubGlobal, hub, defend]);
    expect(review?.intents.map(label).slice(4)).toEqual([runtime, edge, "member-a", "member-b", "member-c"]);
    expect(review?.intents.every((row) => intentAccountRole(row) === "standalone")).toBe(true);
    // The install service reads the plan again and must find the same order and the same digest.
    expect(buildDeploymentReview(review?.intents ?? [])).toEqual(review);
  }
});

it("gives no plan when a part cannot get its place", () => {
  random.repeats = true;
  expect(inUpgradeOrder([gate, hubGlobal, hub, defend].map((name) => stack(name, 1)))).toBeNull();
  // One part alone, as in a repair, always has its place.
  expect(inUpgradeOrder([stack(hub, 1)])?.intents.map(label)).toEqual([hub]);
});
