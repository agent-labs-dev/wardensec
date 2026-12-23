import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The third-party model path is retired. Every model call goes through Bedrock in the customer's own account, so no
// model, agent or sink code may name a fetch target outside *.amazonaws.com. This reads the code itself, not a list
// somebody keeps: a URL literal for any other host under src/llm, src/agent or src/sink fails the build, and so does
// any mention of the router that was removed.
//
// The exceptions are named one by one, each with its reason and the file it lives in, and each must still be there:
// a stale exception fails too, so the list only shrinks.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const DIRS = ["src/llm", "src/agent", "src/sink"];

interface Exception {
  file: string;
  host: string;
  why: string;
}

const EXCEPTIONS: readonly Exception[] = [
  // In-process: the scanner's sink client dials a function in its own process, never the network (sink/local.ts).
  { file: "src/sink/local.ts", host: "sink.local", why: "in-process sink, no socket" },
  // Synthetic secrets the run plants to prove its detectors fire: values to be caught, never dialled.
  { file: "src/llm/canary.ts", host: "bucket.example", why: "synthetic presigned URL canary" },
  { file: "src/llm/canary.ts", host: "db.example.internal", why: "synthetic URL-userinfo canary" },
  // The JSON Schema dialect identifier of the turn schemas: an identifier, never fetched.
  { file: "src/llm/schemas/t2.json", host: "json-schema.org", why: "$schema dialect id" },
  { file: "src/llm/schemas/t3.json", host: "json-schema.org", why: "$schema dialect id" },
];

function sources(dir: string): string[] {
  const abs = join(ROOT, dir);
  if (!existsSync(abs)) return [];
  const out: string[] = [];
  for (const name of readdirSync(abs)) {
    const path = join(abs, name);
    if (statSync(path).isDirectory()) {
      if (name === "__fixtures__" || name === "__vectors__") continue;
      out.push(...sources(relative(ROOT, path)));
    } else if (/\.(ts|js|mjs|json|txt)$/.test(name) && !/\.test\.ts$/.test(name)) {
      out.push(relative(ROOT, path));
    }
  }
  return out;
}

// Every scheme-qualified URL literal and the host it names.
function hostsIn(text: string): string[] {
  return [...text.matchAll(/\b(?:https?|wss?):\/\/(?:[^/@\n]*@)?([A-Za-z0-9.-]+)/g)].map((m) =>
    (m[1] ?? "").toLowerCase(),
  );
}

function allowed(file: string, host: string): boolean {
  if (host === "amazonaws.com" || host.endsWith(".amazonaws.com")) return true;
  return EXCEPTIONS.some((e) => e.file === file && e.host === host);
}

const FILES = DIRS.flatMap(sources);

describe("no third-party model path", () => {
  it("reads the model, agent and sink code", () => {
    expect(FILES.length).toBeGreaterThan(20);
    expect(FILES).toContain("src/llm/bedrock.ts");
    expect(FILES).toContain("src/sink/server.ts");
  });

  it("names no fetch target outside *.amazonaws.com, beyond the named exceptions", () => {
    const outside: string[] = [];
    for (const file of FILES) {
      for (const host of hostsIn(readFileSync(join(ROOT, file), "utf8"))) {
        if (!allowed(file, host)) outside.push(`${file}: ${host}`);
      }
    }
    expect(outside).toEqual([]);
  });

  it("keeps every exception live, so the list only shrinks", () => {
    for (const e of EXCEPTIONS) {
      const text = readFileSync(join(ROOT, e.file), "utf8");
      expect(hostsIn(text), `${e.file}: ${e.host} (${e.why})`).toContain(e.host);
    }
  });

  it("has no trace of the retired router: no openrouter, no /v1/complete, no router module", () => {
    const traces: string[] = [];
    for (const file of FILES) {
      const text = readFileSync(join(ROOT, file), "utf8");
      if (/openrouter/i.test(text)) traces.push(`${file}: openrouter`);
      if (text.includes("/v1/complete")) traces.push(`${file}: /v1/complete`);
    }
    expect(traces).toEqual([]);
    expect(existsSync(join(ROOT, "src/sink/router.ts"))).toBe(false);
    expect(existsSync(join(ROOT, "src/run/steps/model.ts"))).toBe(false);
  });

  it("catches what it is for", () => {
    expect(hostsIn('const BASE = "https://router.example.ai/api/v1";')).toEqual(["router.example.ai"]);
    expect(allowed("src/llm/x.ts", "router.example.ai")).toBe(false);
    expect(allowed("src/llm/x.ts", "bedrock-runtime.eu-west-1.amazonaws.com")).toBe(true);
    expect(allowed("src/llm/x.ts", "slack.com")).toBe(false);
  });
});
