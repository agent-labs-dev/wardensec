import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const HERE = fileURLToPath(new URL(".", import.meta.url));
// The tick is no run: its store lives as long as its process.
const OWN_STORES = ["state-store.ts", "tick-build.ts"];

describe("the state stores of a run", () => {
  it("are all made in one place, so they share the run's write record", () => {
    const makers = readdirSync(HERE, { recursive: true, encoding: "utf8" })
      .filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts") && !file.includes("__fixtures__"))
      .filter((file) => readFileSync(join(HERE, file), "utf8").includes("new StateStore("));
    expect(makers.sort()).toEqual(OWN_STORES);
  });
});
