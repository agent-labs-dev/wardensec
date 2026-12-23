import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { dispatch } from "../cli/dispatch.js";
import type { CommandTable } from "../cli/types.js";
import { ExitCode } from "../model/exit.js";
import { setupDispatch } from "../setup/dispatch.js";
import {
  ADMITTED_NODE_OPTIONS,
  ENV_REFUSAL_EXIT,
  ENV_REFUSALS,
  envRefusal,
  LOG_LEVEL_OVERRIDE_VARIABLE,
  logLevelOverride,
  refusalLine,
  refuseDebugVariables,
} from "./env-guard.js";

const ROOT_DIR = join(dirname(fileURLToPath(import.meta.url)), "../..");

// Debug variables (closes AB M10 step 2): every entry point refuses to start, with one fixed line, when NODE_DEBUG,
// AWS_SDK_JS_LOG, a DEBUG variable or a NODE_OPTIONS other than the chart's exact value is set. Debug output is written
// by code that never passes the logger's redaction, so it cannot be allowed to run.

// Each refused variable, the value it is given here, and the reason it must produce.
const CASES = [
  { name: "NODE_DEBUG", value: "http,net", reason: "NODE_DEBUG" },
  { name: "NODE_DEBUG_NATIVE", value: "SEA", reason: "NODE_DEBUG" },
  { name: "AWS_SDK_JS_LOG", value: "1", reason: "AWS_SDK_JS_LOG" },
  { name: "DEBUG", value: "*", reason: "DEBUG" },
  { name: "DEBUG_COLORS", value: "no", reason: "DEBUG" },
  { name: "DEBUG_FD", value: "1", reason: "DEBUG" },
  { name: "NODE_OPTIONS", value: "--require ./hook.js", reason: "NODE_OPTIONS" },
  { name: "NODE_OPTIONS", value: "--max-old-space-size=4096", reason: "NODE_OPTIONS" },
] as const;

describe("envRefusal", () => {
  it("refuses each debug variable", () => {
    for (const c of CASES) expect(envRefusal({ [c.name]: c.value }), c.name).toBe(c.reason);
  });

  it("starts with none of them set", () => {
    expect(envRefusal({})).toBeNull();
    expect(envRefusal({ PATH: "/usr/bin", HOME: "/home/op", AWS_REGION: "eu-west-1" })).toBeNull();
  });

  it("treats a blank value as unset: Node and every debug library ignore it", () => {
    for (const c of CASES) {
      expect(envRefusal({ [c.name]: "" }), c.name).toBeNull();
      expect(envRefusal({ [c.name]: "  " }), c.name).toBeNull();
      expect(envRefusal({ [c.name]: undefined }), c.name).toBeNull();
    }
  });

  it("admits a variable that only begins with the letters DEBUG, such as a distribution's DEBUGINFOD_URLS", () => {
    expect(envRefusal({ DEBUGINFOD_URLS: "https://debuginfod.example.org" })).toBeNull();
    expect(envRefusal({ DEBUGGER: "1" })).toBeNull();
  });

  // This test's subject changed: the chart still sets no NODE_OPTIONS, but the Defend template's three functions set
  // exactly one value, and the verifier could not boot while the guard refused it.
  it("admits NODE_OPTIONS only at the template's exact value, and refuses any other", () => {
    expect(ADMITTED_NODE_OPTIONS).toEqual(["--disallow-code-generation-from-strings"]);
    expect(envRefusal({ NODE_OPTIONS: "--disallow-code-generation-from-strings" })).toBeNull();
    for (const v of [
      "--disallow-code-generation-from-strings --inspect",
      "--inspect --disallow-code-generation-from-strings",
      " --disallow-code-generation-from-strings",
      "--disallow-code-generation-from-strings ",
      "--disallow-code-generation-from-strings\n--require ./hook.js",
      "--DISALLOW-CODE-GENERATION-FROM-STRINGS",
    ]) {
      expect(envRefusal({ NODE_OPTIONS: v }), v).toBe("NODE_OPTIONS");
    }
  });

  it("admits every NODE_OPTIONS value the templates set, and the templates set only the admitted one", () => {
    const dir = join(ROOT_DIR, "infra/cloudformation");
    const values = readdirSync(dir)
      .filter((f) => f.endsWith(".yaml"))
      .flatMap((f) => [...readFileSync(join(dir, f), "utf8").matchAll(/^\s*NODE_OPTIONS:\s*(.+)$/gm)].map((m) => m[1]));
    expect(values.length).toBeGreaterThanOrEqual(3);
    for (const raw of values) {
      const value = JSON.parse(String(raw).trim()) as string;
      expect(ADMITTED_NODE_OPTIONS).toContain(value);
      expect(envRefusal({ NODE_OPTIONS: value })).toBeNull();
    }
  });

  it("names one reason, in a fixed order, when several are set", () => {
    expect(envRefusal({ NODE_OPTIONS: "--inspect", DEBUG: "*", NODE_DEBUG: "fs" })).toBe("NODE_DEBUG");
    expect(envRefusal({ NODE_OPTIONS: "--inspect", DEBUG: "*" })).toBe("DEBUG");
  });
});

describe("the refusal line", () => {
  it("is one fixed line per reason, which names the variable and none of its value", () => {
    for (const reason of ENV_REFUSALS) {
      const text = refusalLine(reason);
      expect(text.endsWith("\n")).toBe(true);
      expect(text.slice(0, -1)).not.toContain("\n");
      expect(text).toContain(reason);
    }
    expect(refusalLine("DEBUG")).toContain("DEBUG_");
    for (const c of CASES) expect(refusalLine(envRefusal({ [c.name]: c.value }) ?? "DEBUG")).not.toContain(c.value);
  });

  it("exits with the configuration code", () => {
    expect(ENV_REFUSAL_EXIT).toBe(ExitCode.CONFIG_INVALID);
  });

  it("is written once by refuseDebugVariables, which returns the exit code; it writes nothing when clean", () => {
    const err: string[] = [];
    expect(refuseDebugVariables({ AWS_SDK_JS_LOG: "1" }, (s) => void err.push(s))).toBe(ENV_REFUSAL_EXIT);
    expect(err).toEqual([refusalLine("AWS_SDK_JS_LOG")]);
    expect(refuseDebugVariables({}, (s) => void err.push(s))).toBeNull();
    expect(err).toHaveLength(1);
  });
});

describe("each entry point refuses to start under each debug variable", () => {
  const ran: string[] = [];
  const handler = (name: string) => () => {
    ran.push(name);
    return Promise.resolve({ kind: "exit" as const, code: 0 });
  };
  const commands = Object.fromEntries(
    ["run", "console", "signer", "preflight", "selfplay", "show", "suppress", "verify", "cluster"].map((n) => [
      n,
      handler(n),
    ]),
  ) as unknown as CommandTable;

  for (const c of CASES) {
    it(`the deployed entry: ${c.name}=${c.value}`, async () => {
      ran.length = 0;
      const out: string[] = [];
      const err: string[] = [];
      for (const argv of [["run"], ["selfplay", "--verify"], ["--version"], ["--help"], ["bogus"]]) {
        out.length = 0;
        err.length = 0;
        const code = await dispatch(argv, {
          commands,
          env: { [c.name]: c.value },
          stdout: (s) => void out.push(s),
          stderr: (s) => void err.push(s),
        });
        expect(code, argv.join(" ")).toBe(ENV_REFUSAL_EXIT);
        // One line and nothing else: no usage, no version, no license line.
        expect(err).toEqual([refusalLine(c.reason)]);
        expect(out).toEqual([]);
      }
      expect(ran).toEqual([]);
    });

    it(`the setup entry: ${c.name}=${c.value}`, async () => {
      for (const argv of [["setup"], ["setup", "help"], ["setup", "answers"], ["setup", "--bogus"]]) {
        const out: string[] = [];
        const err: string[] = [];
        const code = await setupDispatch(argv, {
          env: { [c.name]: c.value },
          stdout: (s) => void out.push(s),
          stderr: (s) => void err.push(s),
          exists: () => false,
          isTTY: false,
        });
        expect(code, argv.join(" ")).toBe(ENV_REFUSAL_EXIT);
        expect(err).toEqual([refusalLine(c.reason)]);
        expect(out).toEqual([]);
      }
    });
  }

  it("and both still start when no debug variable is set", async () => {
    const out: string[] = [];
    expect(
      await dispatch(["--version"], { commands, env: {}, stdout: (s) => void out.push(s), stderr: () => undefined }),
    ).toBe(ExitCode.OK);
    expect(out.join("")).toMatch(/^warden /);
    const setupOut: string[] = [];
    const code = await setupDispatch(["setup", "help"], {
      env: {},
      stdout: (s) => void setupOut.push(s),
      stderr: () => undefined,
      exists: () => false,
      isTTY: false,
    });
    expect(code).toBe(ExitCode.OK);
    expect(setupOut.join("")).not.toBe("");
  });
});

describe("LOG_OVERRIDE: the break-glass log level", () => {
  it("is set when WARDEN_LOG_LEVEL holds a value, and only then", () => {
    expect(LOG_LEVEL_OVERRIDE_VARIABLE).toBe("WARDEN_LOG_LEVEL");
    expect(logLevelOverride({ WARDEN_LOG_LEVEL: "debug" })).toBe(true);
    expect(logLevelOverride({ WARDEN_LOG_LEVEL: "info" })).toBe(true);
    expect(logLevelOverride({ WARDEN_LOG_LEVEL: "" })).toBe(false);
    expect(logLevelOverride({ WARDEN_LOG_LEVEL: " " })).toBe(false);
    expect(logLevelOverride({})).toBe(false);
  });

  it("never refuses a start: the override is reported, not blocked", () => {
    expect(envRefusal({ WARDEN_LOG_LEVEL: "debug" })).toBeNull();
  });
});
