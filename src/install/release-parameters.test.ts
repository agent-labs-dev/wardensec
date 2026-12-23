import { expect, it } from "vitest";
import { RELEASE_PARAMETERS, RETIRING_PARAMETERS, SERIAL_RETIRING_PARAMETERS } from "./release-parameters.js";
import { WALK_STACK_PROOFS } from "./setup-walk-proof.js";

it("submits on removal exactly the release store's registered parameters, changing only the committed Retiring", () => {
  const registry: Readonly<Record<string, string>> = WALK_STACK_PROOFS["A02:release"];
  expect([...RELEASE_PARAMETERS].sort()).toEqual(
    Object.keys(registry)
      .filter((name) => name !== "DeployRoleSuffix")
      .sort(),
  );
  expect(Object.keys(SERIAL_RETIRING_PARAMETERS).sort()).toEqual(Object.keys(registry).sort());
  expect(registry.DeployRoleSuffix).toBe("source");
  expect(SERIAL_RETIRING_PARAMETERS.DeployRoleSuffix).toBe("previous stack value");
  expect(registry.Retiring).toBe("committed");
  expect(Object.entries(RETIRING_PARAMETERS).filter(([, value]) => value !== "previous stack value")).toEqual([
    ["Retiring", "yes"],
  ]);
});
