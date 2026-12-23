import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import * as tools from "../src/agent/tools.js";
import { CONFIG, fenceFindings, layerOf, resolveSpecifier, specifiers } from "./layers.js";
import { L1_MODULES } from "./purity.typecheck.js";

// A1.2: the agent layer is an L2 module that may import L0, L1, src/llm and exactly one network module,
// src/awslite/svc/bedrock-runtime.ts; its tools are L1 pure functions. tools/layers.test.ts holds every fence in
// tools/layers.json to the product tree; this suite holds the agent's fence to what the design says it is.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const AGENT = "src/agent/";
const agentFiles = readdirSync(join(ROOT, AGENT))
  .filter((f) => f.endsWith(".ts") && !/\.(test|typecheck)\.ts$/.test(f))
  .map((f) => `${AGENT}${f}`);
const text = (f: string) => readFileSync(join(ROOT, f), "utf8");

describe("the agent layer's fence", () => {
  const fence = CONFIG.fences.find((f) => f.module === AGENT);

  it("is the design's: L0, L1, src/llm and the Bedrock Runtime client, never the estate's hands or any SDK", () => {
    expect(fence?.may_import).toEqual(["L0", "L1", "src/llm/", "src/agent/", "src/awslite/svc/bedrock-runtime.ts"]);
    expect(fence?.never).toEqual([
      "src/collectors/",
      "src/state/",
      "src/signer/",
      "src/verifier/",
      "src/defend/",
      "src/console/",
    ]);
    expect(fence?.packages).toEqual(["zod"]);
    expect(layerOf("src/agent/credentials.ts")).toBe("L2");
  });

  it("holds every agent module to it, and lets exactly one of them reach the network, through the one client", () => {
    expect(agentFiles).toEqual(expect.arrayContaining(["src/agent/credentials.ts", "src/agent/tools.ts"]));
    expect(fenceFindings(new Map(agentFiles.map((f) => [f, text(f)])))).toEqual([]);
    const outside = agentFiles.flatMap((f) =>
      specifiers(ts.createSourceFile(f, text(f), ts.ScriptTarget.ES2022, true))
        .map((s) => resolveSpecifier(f, s))
        .filter((to) => to.startsWith("src/awslite/"))
        .map((to) => `${f} -> ${to}`),
    );
    expect(outside).toEqual(["src/agent/credentials.ts -> src/awslite/svc/bedrock-runtime.ts"]);
  });
});

describe("the agent's tools", () => {
  it("are an L1 module, held pure by the purity proof", () => {
    expect(layerOf("src/agent/tools.ts")).toBe("L1");
    expect(L1_MODULES).toContain("src/agent/tools.ts");
    const imports = specifiers(ts.createSourceFile("t.ts", text("src/agent/tools.ts"), ts.ScriptTarget.ES2022, true))
      .map((s) => resolveSpecifier("src/agent/tools.ts", s))
      .map((to) => layerOf(to));
    for (const l of imports) expect(["L0", "L1"]).toContain(l);
  });

  it("export only functions, none of them async or a generator, each answering with data", () => {
    const exported = Object.entries(tools);
    expect(exported.length).toBeGreaterThan(0);
    for (const [name, value] of exported) {
      expect(typeof value, name).toBe("function");
      expect((value as () => unknown).constructor.name, name).toBe("Function");
    }
    expect(tools.graph("h:a" as never, "h:b" as never)).toEqual({ ok: false, code: "FQ_GRAPH_UNAVAILABLE" });
  });
});
