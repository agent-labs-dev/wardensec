import { describe, expect, it } from "vitest";
import { z } from "zod";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { kernelDefaultPolicy, SCANNER_POLICY_KEYS } from "../config/ledger-policy.js";
import { loadConfig } from "../config/load.js";
import { MINIMAL_CONFIG_YAML } from "./__fixtures__/samples.js";
import { WardenConfig } from "./config.js";
import { ConfigInvalidError } from "./errors.js";

// (NON-GOALS): config.yaml holds install facts only. Everything that widens, narrows, demotes or silences detection is
// a policy key, whose default is the kernel's and whose every change is a signed record. So no key of config.yaml may
// be a policy key, and a config.yaml that writes one is refused at boot.

function unwrap(s: unknown): unknown {
  let inner = s;
  for (;;) {
    if (
      inner instanceof z.ZodDefault ||
      inner instanceof z.ZodPrefault ||
      inner instanceof z.ZodOptional ||
      inner instanceof z.ZodNullable
    ) {
      inner = (inner as { unwrap(): unknown }).unwrap();
    } else if (inner instanceof z.ZodPipe) {
      inner = (inner as unknown as { in: unknown }).in;
    } else {
      return inner;
    }
  }
}

// Every dotted path of a schema down to its leaves.
function paths(schema: unknown, prefix = ""): string[] {
  const inner = unwrap(schema);
  if (!(inner instanceof z.ZodObject)) return [prefix];
  return Object.entries(inner.shape).flatMap(([k, s]) => paths(s, prefix === "" ? k : `${prefix}.${k}`));
}

// empties both lists that once named an overlap: llm.enabled is the ledger's alone (the log profile's model is off by
// its profile, not by a config switch), and the 16 keys that became policy rows in are gone from config.yaml. The lists
// stay, closed and empty, so no overlap can reappear unseen.
const RESTRAINT_ONLY: readonly string[] = [];
const UNTIL_CO_03: readonly string[] = [];

describe("config.yaml holds install facts only", () => {
  const configPaths = paths(WardenConfig);

  it("has no key that is a policy key", () => {
    expect(configPaths.length).toBeGreaterThan(50);
    const policy = new Set(SCANNER_POLICY_KEYS);
    const overlap = configPaths.filter((p) => policy.has(p) || SCANNER_POLICY_KEYS.some((k) => p.startsWith(`${k}.`)));
    expect([...overlap].sort()).toEqual([...RESTRAINT_ONLY, ...UNTIL_CO_03].sort());
  });

  it("has no area only policy carries", () => {
    const top = new Set(configPaths.map((p) => p.split(".")[0]));
    for (const area of [
      "rules",
      "allowlists",
      "suppressions",
      "assets",
      "revocations",
      "cognito",
      "detectors",
      "agent",
    ]) {
      expect(top.has(area), area).toBe(false);
    }
  });

  it.each([
    ["rules:\n  packs: [core]\n"],
    ["allowlists:\n  cdn_provider: fastly\n"],
    ["assets:\n  sensitive_buckets: [payroll]\n"],
    ["revocations: []\n"],
  ])("refuses a config.yaml that writes a policy area: %j", (extra) => {
    const paths = makeEstate({ config: `${MINIMAL_CONFIG_YAML}${extra}` });
    let caught: unknown;
    try {
      loadConfig({ paths, env: {} });
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(ConfigInvalidError);
    expect((caught as ConfigInvalidError).exitCode).toBe(65);
  });

  it("refuses a policy key nested under an install area", () => {
    for (const [area, key] of [
      ["digest", "min_severity: low"],
      ["kubernetes", "configmap_values: off"],
    ] as const) {
      const yaml = MINIMAL_CONFIG_YAML.includes(`\n${area}:\n`)
        ? MINIMAL_CONFIG_YAML.replace(`\n${area}:\n`, `\n${area}:\n  ${key}\n`)
        : `${MINIMAL_CONFIG_YAML}${area}:\n  ${key}\n`;
      expect(() => loadConfig({ paths: makeEstate({ config: yaml }), env: {} })).toThrow(ConfigInvalidError);
    }
  });

  it("loads detection's policy from the kernel's defaults, whatever config.yaml says", () => {
    const loaded = loadConfig({ paths: makeEstate(), env: {} });
    const defaults = kernelDefaultPolicy();
    expect(defaults.refused).toEqual([]);
    expect(loaded.policy).toEqual(defaults.policy);
    expect(loaded.allowlists).toEqual(defaults.allowlists);
  });
});
