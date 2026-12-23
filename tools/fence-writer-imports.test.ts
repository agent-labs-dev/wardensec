import { describe, expect, it } from "vitest";
import { trustPathBuild } from "./build-lambda.js";

// The fence writer is a closed graph: its entry, the fence document, the kernel's clock and the package-free AWS
// client, and node: builtins. No package, no model, no network code but IAM's client can reach the one principal that
// writes a fence policy.

const ALLOWED: readonly RegExp[] = [
  /^src\/fence-writer\/index\.ts$/,
  /^src\/verifier\/actions\/fence\.ts$/,
  /^src\/json\/parse\.ts$/,
  /^src\/authority\/kernel\/[A-Za-z0-9_/.-]+\.ts$/,
  /^src\/awslite\/[A-Za-z0-9_/.-]+\.ts$/,
];

describe("the fence writer's import graph", () => {
  it("is closed: every module in its zip is on the list, and it requires nothing but node: builtins", {
    timeout: 180_000,
  }, () => {
    const { inputs, builtins } = trustPathBuild("fence-writer");
    expect(inputs).toContain("src/fence-writer/index.ts");
    expect(inputs).toContain("src/verifier/actions/fence.ts");
    expect(inputs.filter((p) => !ALLOWED.some((re) => re.test(p)) || /node_modules|\.test\.ts$/.test(p))).toEqual([]);
    for (const spec of builtins) expect(spec, spec).toMatch(/^node:[a-z_/]+$/);
  });
});
