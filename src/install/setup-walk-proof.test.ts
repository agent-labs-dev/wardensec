import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../release/canon.js";
import {
  requireWalkProof,
  WALK_STACK_PROOFS,
  type WalkProofClass,
  type WalkStackOperation,
  walkValueProof,
} from "./setup-walk-proof.js";

const templates: Record<WalkStackOperation, string> = {
  "A02:base": "base",
  "A02:sign-in": "base-sign-in",
  "A02:boundaries": "boundaries",
  "A02:deploy-ecs": "base-deploy-ecs",
  "A02:deploy-eks": "base-deploy",
  "A02:release": "release",
  "A02:release-foundation": "release-foundation",
  "A02:seal": "release",
  "A02:store-follow": "release",
  "A02:applier-create": "applier",
  "A02:applier-activate": "applier",
  "A02:gate": "gate",
  A05: "cluster",
  A05e: "ecs",
  A06: "hub",
  "A06c:gate": "gate",
  A07: "hub-global",
  A08: "address",
  A10: "edge",
  A10b: "edge",
  A11e: "ecs",
  "A11:close": "gate",
  "A11e:close": "gate",
  "A06:regional": "member",
};

describe("whole-walk request proofs", () => {
  it.each(Object.entries(templates) as [WalkStackOperation, string][])(
    "classes every effective parameter of %s",
    (operation, name) => {
      const parsed = parseTemplateStrict(readFileSync(`infra/cloudformation/wardensec-${name}.yaml`)) as {
        Parameters: Record<string, unknown>;
      };
      expect(Object.keys(WALK_STACK_PROOFS[operation]).sort()).toEqual(Object.keys(parsed.Parameters).sort());
    },
  );

  const write = { kind: "stack", operation: "A11e" } as const;
  const registry = WALK_STACK_PROOFS[write.operation];
  const effective = Object.fromEntries(Object.keys(registry).map((key) => [key, "fixture"]));
  const proofs = Object.fromEntries(
    Object.entries(registry).map(([key, kind]) => [key, walkValueProof(kind, "fixture")]),
  );

  it("requires a proof for every effective value", () => {
    expect(() => requireWalkProof(write, effective, proofs)).not.toThrow();
    expect(() => requireWalkProof(write, { ...effective, Unreviewed: "" }, proofs)).toThrow("approved Unreviewed");
    expect(() => requireWalkProof(write, effective, { ...proofs, Workload: undefined })).toThrow("approved Workload");
  });

  it.each([
    ["committed", "ZoneA"],
    ["source", "Vpc"],
    ["release", "ImageDigest"],
    ["bytes", "ConfigVersion"],
  ] as const)("holds %s %s to its value", (kind: WalkProofClass, name) => {
    expect(registry[name]).toBe(kind);
    expect(() => requireWalkProof(write, { ...effective, [name]: "changed" }, proofs)).toThrow(`approved ${name}`);
  });
});
