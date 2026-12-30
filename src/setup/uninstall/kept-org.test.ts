import { expect, it } from "vitest";
import { ORG_POLICIES_STAY } from "../../footprint/organization-words.js";
import { STOPPED_LEAVES, stoppedLeaves } from "./kept.js";

it("tells a stopped removal that the organization's policies keep denying until wardensec-org is deleted", () => {
  const [first = ""] = STOPPED_LEAVES;
  expect(first).toContain("your own self-managed StackSets");
  expect(first).toContain("they delete wardensec-org");
  // Its own last sentence still follows.
  expect(first).toMatch(/until you run warden uninstall --cleanup after removal finishes\.$/);
});

it("says the organization's part whatever the cluster still holds, on EKS and on ECS", () => {
  for (const kubeWriters of [true, false])
    for (const ecs of [true, false]) expect(stoppedLeaves(kubeWriters, ecs).join("\n")).toContain(ORG_POLICIES_STAY);
});
