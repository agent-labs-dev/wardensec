import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { z } from "zod";
import { POLICY_KEYS } from "../src/authority/kernel/policykeys.js";
import { makeEstate } from "../src/config/__fixtures__/estate.js";
import { loadConfig } from "../src/config/load.js";
import { fullEnv } from "../src/install/__fixtures__/value-env.js";
import { gateDocs } from "../src/install/gate-docs.js";
import { MINIMAL_CONFIG_YAML } from "../src/model/__fixtures__/samples.js";
import { WardenConfig, WIRING_KEYS } from "../src/model/config.js";
import { ConfigInvalidError } from "../src/model/errors.js";
import { checkScanCadence } from "./manifests.js";

// 2.1 and section 9: config.yaml holds wiring only. Every key of its schema is in WIRING_KEYS, no key is also a policy
// row, and the schema is strict, so a key a release retired is refused at boot (exit 65) rather than read, or silently
// dropped.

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

function paths(schema: unknown, prefix = ""): string[] {
  const inner = unwrap(schema);
  if (!(inner instanceof z.ZodObject)) return [prefix];
  return Object.entries(inner.shape).flatMap(([k, s]) => paths(s, prefix === "" ? k : `${prefix}.${k}`));
}

// Every object of the schema, with its path, so strictness is held at every depth.
function objects(schema: unknown, prefix = ""): [string, z.ZodObject][] {
  const inner = unwrap(schema);
  if (!(inner instanceof z.ZodObject)) return [];
  return [
    [prefix, inner],
    ...Object.entries(inner.shape).flatMap(([k, s]) => objects(s, prefix === "" ? k : `${prefix}.${k}`)),
  ];
}

// Every leaf path a YAML mapping writes (a list is a leaf, as it is in the schema).
function yamlPaths(v: unknown, prefix = ""): string[] {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return [prefix];
  return Object.entries(v as Record<string, unknown>).flatMap(([k, s]) =>
    yamlPaths(s, prefix === "" ? k : `${prefix}.${k}`),
  );
}

// The keys this release retired from config.yaml: the 16 that became policy rows, the model switch the ledger holds,
// the provider (Bedrock only, 4.6), and the interval's floor and ceiling (the schedule's bounds are the
// scan.interval_seconds row's, and the dead-man's window is the profile's).
const RETIRED = [
  "scan.interval_seconds",
  "scan.interval_min_seconds",
  "scan.interval_max_seconds",
  "scan.anchor_utc",
  "scan.manual_min_gap_seconds",
  "scan.manual_max_per_day",
  "budget.api_calls_per_account",
  "budget.region_concurrency",
  "budget.bytes_per_collector",
  "budget.insights_gb_per_run",
  "kubernetes.crd_groups",
  "digest.timezone",
  "digest.max_items",
  "digest.board_weekday",
  "digest.critical_reminder_days",
  "digest.high_reminder_days",
  "digest.quiet_posts",
  "digest.dashboard",
  "llm.enabled",
  "llm.provider",
] as const;

const SAMPLE: Readonly<Record<(typeof RETIRED)[number], string>> = {
  "scan.interval_seconds": "3600",
  "scan.interval_min_seconds": "3600",
  "scan.interval_max_seconds": "86400",
  "scan.anchor_utc": '"06:00"',
  "scan.manual_min_gap_seconds": "1800",
  "scan.manual_max_per_day": "6",
  "budget.api_calls_per_account": "25000",
  "budget.region_concurrency": "4",
  "budget.bytes_per_collector": "200MiB",
  "budget.insights_gb_per_run": "20",
  "kubernetes.crd_groups": "[]",
  "digest.timezone": "Etc/UTC",
  "digest.max_items": "5",
  "digest.board_weekday": "mon",
  "digest.critical_reminder_days": "7",
  "digest.high_reminder_days": "30",
  "digest.quiet_posts": "false",
  "digest.dashboard": "true",
  "llm.enabled": "false",
  "llm.provider": "openrouter",
};

// A config.yaml that also writes `key`, under its area (merged into the area when MINIMAL_CONFIG_YAML has it).
function withKey(key: string, value: string): string {
  const [area, leaf] = key.split(".") as [string, string];
  return MINIMAL_CONFIG_YAML.includes(`\n${area}:\n`)
    ? MINIMAL_CONFIG_YAML.replace(`\n${area}:\n`, `\n${area}:\n  ${leaf}: ${value}\n`)
    : `${MINIMAL_CONFIG_YAML}${area}:\n  ${leaf}: ${value}\n`;
}

describe("config.yaml holds wiring only", () => {
  const schemaPaths = paths(WardenConfig);

  it("has exactly the keys WIRING_KEYS names", () => {
    expect([...schemaPaths].sort()).toEqual([...WIRING_KEYS].sort());
    expect(new Set(WIRING_KEYS).size).toBe(WIRING_KEYS.length);
  });

  it("has no key a policy row also holds, at any depth", () => {
    for (const w of WIRING_KEYS) {
      for (const p of POLICY_KEYS) {
        expect(w === p || w.startsWith(`${p}.`) || p.startsWith(`${w}.`), `${w} / ${p}`).toBe(false);
      }
    }
  });

  it("keeps none of the retired keys", () => {
    for (const k of RETIRED) expect(WIRING_KEYS, k).not.toContain(k);
  });

  it("is strict at every depth: an unknown key is an issue, never stripped", () => {
    const all = objects(WardenConfig);
    expect(all.length).toBeGreaterThan(10);
    for (const [path, o] of all) {
      expect((o.def.catchall as unknown) instanceof z.ZodNever, path || "(root)").toBe(true);
    }
  });

  it.each(RETIRED)("refuses a config.yaml that still writes %s, with exit 65", (key) => {
    const yaml = withKey(key, SAMPLE[key]);
    let caught: unknown;
    try {
      loadConfig({ paths: makeEstate({ config: yaml }), env: {} });
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(ConfigInvalidError);
    expect((caught as ConfigInvalidError).exitCode).toBe(65);
  });

  it("loads the minimal config.yaml, which writes no retired key", () => {
    expect(() => loadConfig({ paths: makeEstate(), env: {} })).not.toThrow();
  });

  // This test's subject changed: the kustomize ConfigMap is deleted, and the gate writes the chart's two config.yaml
  // documents (src/install/gate-docs.ts).
  it("the gate writes config.yaml documents (daily and hourly) with wiring keys only and no schedule setting", () => {
    const d = gateDocs(fullEnv());
    if (!d.ok) throw new Error(d.reasons.join("; "));
    const configs = [d.docs.config["config.yaml"], d.docs.logConfig["config.yaml"]].filter(
      (t): t is string => typeof t === "string",
    );
    expect(configs.length).toBe(2);
    const wiring = new Set(WIRING_KEYS);
    for (const text of configs) {
      const doc = parseAllDocuments(text)[0]?.toJS() as Record<string, unknown>;
      for (const p of yamlPaths(doc)) expect(wiring.has(p), p).toBe(true);
      expect(checkScanCadence((doc.scan ?? {}) as Record<string, unknown>, "gate")).toEqual([]);
    }
  });

  it("names a config.yaml scan block that writes a schedule setting", () => {
    expect(checkScanCadence({ profile: "log" }, "cm")).toEqual([]);
    expect(checkScanCadence({}, "cm")).toEqual([]);
    expect(checkScanCadence({ profile: "full", interval_seconds: 3600 }, "cm")).toEqual([
      "cm: config.yaml scan.interval_seconds is a setting signed in the console, not wiring",
    ]);
  });
});
