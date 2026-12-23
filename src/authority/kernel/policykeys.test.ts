import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { Allowlists, PolicyFile } from "../../model/config.js";
import { optInExtra, REFERENCE_SCOPE } from "../../obs/catalog.js";
import { LABEL_DOMAINS } from "../../obs/labels.js";
import { THRESHOLDS } from "../../obs/thresholds.js";
import { catalogPath, parseCatalog } from "../../rules/catalog.js";
import { neverQuietSelfCodes } from "../../rules/selfcodes/index.js";
import { GOOD, PRICES, WHEN_AND_SPEND } from "../__fixtures__/policy-samples.js";
import { canon } from "./canon.js";
import { fromLastModified } from "./clock.js";
import neverQuietFile from "./data/never-quiet.json" with { type: "json" };
import { POLICY_AREAS } from "./policykeys/index.js";
import {
  DEBUG_MAX_S,
  FORWARDING_SENTENCE,
  MAX_PRICED_SCOPE,
  OBS_QUIET_MAX_S,
  obsLabelSeries,
  optInCeiling,
  optInSeries,
  SLO_LOOSER_MAX_S,
  SLO_TARGETS,
} from "./policykeys/observe.js";
import {
  checkPolicyExpiry,
  evaluateChange,
  isNeverQuiet,
  NEVER_QUIET,
  POLICY_DEFAULTS,
  POLICY_KEY_TABLE,
  POLICY_KEYS,
  POLICY_REFUSALS,
  type PolicyClass,
  policyLicenseNeed,
  policyRow,
  replayKey,
  rowAdmits,
  valueSha256,
} from "./policykeys.js";
import type { Json } from "./strictjson.js";

// The leaf keys of a schema: a nested strict object contributes `parent.child`, at any depth (`agents.budget.day_usd`),
// unless the dotted path is itself a key whose one value is an object (`observe.endpoint`, `scope.accounts`); anything
// else is a leaf.
function leaves(schema: z.ZodObject, prefix = ""): string[] {
  const out: string[] = [];
  for (const [k, s] of Object.entries(schema.shape)) {
    let inner: unknown = s;
    while (inner instanceof z.ZodDefault || inner instanceof z.ZodPrefault || inner instanceof z.ZodOptional) {
      inner = (inner as { unwrap(): unknown }).unwrap();
    }
    const path = `${prefix}${k}`;
    if (inner instanceof z.ZodObject && (prefix === "" || !Object.hasOwn(POLICY_KEY_TABLE, path))) {
      out.push(...leaves(inner, `${path}.`));
    } else out.push(path);
  }
  return out;
}

const POLICY_LEAVES = leaves(PolicyFile as unknown as z.ZodObject);
const ALLOWLIST_LEAVES = Object.keys(Allowlists.shape).map((k) => `allowlists.${k}`);

function setAt(target: Record<string, unknown>, key: string, value: unknown): void {
  const parts = key.split(".");
  let o = target;
  for (const p of parts.slice(0, -1)) {
    if (o[p] === undefined) o[p] = {};
    o = o[p] as Record<string, unknown>;
  }
  o[parts.at(-1) as string] = value;
}

// The value a key holds, as the loader reads it.
function loaderValue(key: string, v: Json): unknown {
  return POLICY_KEY_TABLE[key]?.encoding === "permille" ? (v as number) / 1000 : v;
}

// Runs one change from the default and returns its class or its refusal.
function classOf(change: Record<string, unknown>, before?: Json): PolicyClass | string {
  const b = before ?? (POLICY_DEFAULTS[change.key as string] as Json);
  const v = evaluateChange(change, b);
  return v.ok ? (v.long ? `${v.class}+long` : v.class) : `refused:${v.reason}`;
}

// Assurance lives in authority. A model target also lives there and cannot be loaded from an unsigned scanner file.
const KERNEL_ONLY = /^(?:assurance\.|agents\.model_target$)/;
const LOADER_KEYS = POLICY_KEYS.filter((k) => !KERNEL_ONLY.test(k));

describe("the table covers PolicyFile and Allowlists, and the kernel's own assurance rows, and nothing else", () => {
  it("has one row per leaf key", () => {
    expect([...LOADER_KEYS].sort()).toEqual([...POLICY_LEAVES, ...ALLOWLIST_LEAVES].sort());
    expect(POLICY_KEYS.filter((k) => KERNEL_ONLY.test(k))).toEqual([
      "agents.model_target",
      ...POLICY_AREAS.assurance.map((r) => r.key),
    ]);
  });

  it("indexes nine areas, observe and export, assurance and watch holding their own keys", () => {
    expect(Object.keys(POLICY_AREAS)).toEqual([
      "detection",
      "notify",
      "intel",
      "assets",
      "defend",
      "observe",
      "export",
      "assurance",
      "watch",
    ]);
    expect(POLICY_AREAS.observe.map((r) => r.key)).toEqual([
      "observe.endpoint",
      "observe.labels",
      "observe.emf",
      "observe.otlp",
      "observe.log_level",
      "observe.slo",
      "observe.unit_prices",
    ]);
    expect(POLICY_AREAS.export.map((r) => r.key)).toEqual(["export.targets"]);
    for (const [area, rows] of Object.entries(POLICY_AREAS)) {
      for (const r of rows) expect(POLICY_KEY_TABLE[r.key]?.area).toBe(area);
    }
  });

  it("has no notify.targets row (C10) and no row makes a Witness channel a key", () => {
    expect(policyRow("notify.targets")).toBeNull();
    for (const k of POLICY_KEYS) expect(k.startsWith("witness")).toBe(false);
  });

  it("puts a ceiling on exactly the allowlist and asset rows", () => {
    const ceilinged = POLICY_KEYS.filter((k) => POLICY_KEY_TABLE[k]?.ceiling === true).sort();
    expect(ceilinged).toEqual(POLICY_KEYS.filter((k) => /^(allowlists|assets|network)\./.test(k)).sort());
  });

  it("flags exactly the observe and export rows license-exempt to narrow", () => {
    const flagged = POLICY_KEYS.filter((k) => POLICY_KEY_TABLE[k]?.license_exempt_narrowing === true).sort();
    expect(flagged).toEqual(POLICY_KEYS.filter((k) => /^(observe|export)\./.test(k)).sort());
  });
});

describe("defaults", () => {
  it("project to exactly what the loader reads from empty files", () => {
    const policy: Record<string, unknown> = {};
    const allow: Record<string, unknown> = {};
    for (const key of LOADER_KEYS) {
      const v = loaderValue(key, POLICY_DEFAULTS[key] as Json);
      if (key.startsWith("allowlists.")) setAt(allow, key.slice("allowlists.".length), v);
      else setAt(policy, key, v);
    }
    expect(policy).toEqual(PolicyFile.parse({}));
    expect(allow).toEqual(Allowlists.parse({}));
    expect(PolicyFile.parse(policy)).toEqual(policy);
  });

  it("cannot be changed in place", () => {
    expect(Object.isFrozen(POLICY_DEFAULTS["rules.packs"])).toBe(true);
    expect(() => (POLICY_DEFAULTS["rules.packs"] as string[]).push("edge")).toThrow(TypeError);
  });

  it("are each admitted by their row", () => {
    for (const key of POLICY_KEYS) expect(rowAdmits(POLICY_KEY_TABLE[key] as never, POLICY_DEFAULTS[key])).toBe(true);
  });
});

const BAD: Record<string, unknown[]> = {
  "rules.packs": ["crypto", 1],
  "rules.shadow_days": [0, 91, 1.5, "7"],
  "rules.precision_bar": [-1, 1001, 0.95],
  "digest.min_severity": ["low"],
  "agent.standing_rules": ["has `ticks`", "two\nlines", "", "x".repeat(301), "zero​width"],
  "assets.classes": [
    { match: {}, class: "identity" },
    { match: { tag: "a=b" }, class: "none" },
    { match: { tag: "a=b" }, class: "identity", extra: 1 },
  ],
  "assets.signing_apis": ["arn:aws:execute-api:us-east-1:*:abcdef0123"],
  "network.org_egress_cidrs": ["10.0.0.0/33", "10.0.0/8", "2001:db8::1::/64", "::/129"],
  "allowlists.deployer_principals": ["arn:aws:iam::*:role/deploy-*"],
  "allowlists.dormant_by_design": [
    {
      arn: "arn:aws:iam::123456789012:role/*",
      kind: "break_glass",
      owner: "sec",
      reason: "r",
      reviewed: "2026-09-01",
      expires: "2026-10-01",
    },
    {
      arn: "arn:aws:iam::123456789012:role/x",
      kind: "break_glass",
      owner: "sec",
      reason: "r",
      reviewed: "2026-09-01",
      expires: "2026-12-31",
    },
    {
      arn: "arn:aws:iam::123456789012:role/x",
      kind: "break_glass",
      owner: "sec",
      reason: "r",
      reviewed: "2026-02-30",
      expires: "2026-03-01",
    },
  ],
  "allowlists.image_registries": ["Registry.example"],
  "observe.endpoint": [
    { families: ["liveness"], health_json: false },
    { families: ["detail", "detail"], health_json: false },
    { families: [] },
  ],
  "observe.labels": [
    { scope: "cluster", rules: false, orders: false },
    { scope: "none", rules: 1, orders: false },
  ],
  "observe.emf": ["on", true],
  "observe.otlp": [
    { signals: ["metrics"], endpoint_sha256: null },
    { signals: ["profiles"], endpoint_sha256: "a".repeat(64) },
    { signals: [], endpoint_sha256: "A".repeat(64) },
  ],
  "observe.log_level": ["trace"],
  "scope.accounts": [
    { mode: "all", accounts: ["111111111111"] },
    { mode: "some", accounts: [] },
    { mode: "only", accounts: ["11111111111"] },
  ],
  "scope.regions": [
    { mode: "except", regions: ["us-east-1"] },
    { mode: "only", regions: ["us-east-10"] },
  ],
  "scope.clusters": [{ mode: "only", clusters: ["arn:aws:eks:us-east-1:111111111111:nodegroup/x"] }],
  "kubernetes.crd_groups": ["core", "Cert-manager.io", ""],
  "sensors.flowlogs": [
    { on: true, regions: [], max_gb_per_run: 501 },
    { on: true, regions: [] },
  ],
  "sensors.eks_audit_gb_per_run": [0, 201],
  "scan.interval_seconds": [3599, 86_401],
  "scan.anchor_utc": ["24:00", "6:00", "06:00:00"],
  "scan.manual_min_gap_seconds": [599],
  "scan.manual_max_per_day": [0, 25],
  "scan.paused": [{ until: "tomorrow" }, { until: "2026-10-21T00:00:00Z", by: "x" }, false],
  "budget.api_calls_per_account": [4999, 200_001],
  "budget.region_concurrency": [0, 17],
  "budget.bytes_per_collector": [15, 1025],
  "budget.insights_gb_per_run": [0, 201],
  "digest.timezone": ["utc", "Europe/../etc", "x".repeat(65)],
  "digest.board_weekday": ["monday"],
  "digest.max_items": [0, 21],
  "digest.critical_reminder_days": [0, 31],
  "digest.high_reminder_days": [91],
  "agents.models": [{ lead: "anthropic.claude-unknown" }, { planner: "off" }],
  "agents.budget.day_usd": [-1, 50_001],
  "agents.max_cases": [0, 13],
  "intel.advisories.fetch": ["weekly", "LIVE", ""],
  "intel.advisories.sbom_export": ["yes", 1],
  "notify.vuln_ids": ["yes", 1],
  "intel.advisories.sbom_admin_account": ["12345", "arn:aws:iam::210987654321:root"],
  "agents.max_gb_scanned_day": [51],
  "agents.proposals": ["approve"],
  "observe.slo": [{ completeness: 1000 }, { completeness: 0 }, { latency: 900 }, { cadence: 990.5 }],
  "observe.unit_prices": [
    { unit: "Alarm", usd_micros: 1, dated: "2026-10-01" },
    { unit: "alarm", usd_micros: -1, dated: "2026-10-01" },
    { unit: "alarm", usd_micros: 1, dated: "2026-02-30" },
  ],
  "export.targets": [
    { id: "x-17", sink: "files", formats: ["csv"], content: ["runs"], min_severity: "low", text_mode: "ids_only" },
    { id: "x-01", sink: "s3", formats: ["csv"], content: ["runs"], min_severity: "low", text_mode: "ids_only" },
    { id: "x-01", sink: "files", formats: [], content: ["runs"], min_severity: "low", text_mode: "ids_only" },
    { id: "x-01", sink: "files", formats: ["csv"], content: ["runs"], min_severity: "low", text_mode: "raw" },
  ],
};

describe("row checks are never looser than the loader", () => {
  for (const [key, items] of Object.entries({ ...GOOD, ...PRICES, ...WHEN_AND_SPEND })) {
    it(`${key}: what the row admits, the loader reads`, () => {
      const row = POLICY_KEY_TABLE[key];
      expect(row).toBeDefined();
      for (const item of items) {
        // An item the default already holds (`agents.proposals` holds every kind) is read as the default.
        const value = row?.shape === "list" ? [...new Set([...(POLICY_DEFAULTS[key] as Json[]), item])] : item;
        expect(rowAdmits(row as never, value)).toBe(true);
        const policy: Record<string, unknown> = {};
        if (key.startsWith("allowlists.")) {
          setAt(policy, key.slice("allowlists.".length), loaderValue(key, value as Json));
          expect(Allowlists.safeParse(policy).success).toBe(true);
        } else {
          setAt(policy, key, loaderValue(key, value as Json));
          expect(PolicyFile.safeParse(policy).success).toBe(true);
        }
      }
    });
  }
  for (const [key, items] of Object.entries(BAD)) {
    it(`${key}: refuses what the loader refuses`, () => {
      const row = POLICY_KEY_TABLE[key];
      for (const item of items) expect(rowAdmits(row as never, row?.shape === "list" ? [item] : item)).toBe(false);
    });
  }

  it("maps check subject and value", () => {
    const status = POLICY_KEY_TABLE["rules.status"] as never;
    expect(rowAdmits(status, { "V-012": "shadow" })).toBe(true);
    expect(rowAdmits(status, { "V-012": "off" })).toBe(false);
    expect(rowAdmits(status, { v12: "live" })).toBe(false);
    const pools = POLICY_KEY_TABLE["cognito.pools"] as never;
    const ok = { "eu-west-1_AbCdE1": { self_signup: false, auth_flows: ["ALLOW_USER_SRP_AUTH"], tier_min: "PLUS" } };
    expect(rowAdmits(pools, ok)).toBe(true);
    expect(PolicyFile.safeParse({ cognito: { pools: ok } }).success).toBe(true);
    expect(rowAdmits(pools, { "eu-west-1_AbCdE1": { auth_flows: ["USER_SRP"] } })).toBe(false);
  });
});

describe("classes both ways", () => {
  const cases: [Record<string, unknown>, string, Json?][] = [
    [{ key: "rules.packs", op: "add", value: "edge" }, "loud"],
    [{ key: "rules.packs", op: "remove", value: "edge" }, "quiet", ["core", "edge"]],
    [{ key: "rules.packs", op: "remove", value: "core" }, "refused:fixed_key"],
    [{ key: "detectors.packs", op: "add", value: "crypto" }, "loud"],
    [{ key: "detectors.packs", op: "remove", value: "core" }, "refused:fixed_key", ["core", "crypto"]],
    [{ key: "rules.shadow_days", op: "set", value: 14 }, "quiet"],
    [{ key: "rules.shadow_days", op: "set", value: 3 }, "loud"],
    [{ key: "rules.precision_bar", op: "set", value: 990 }, "quiet"],
    [{ key: "rules.precision_bar", op: "set", value: 800 }, "loud"],
    [{ key: "rules.min_reviews", op: "set", value: 5 }, "quiet"],
    [{ key: "rules.min_reviews", op: "set", value: 1 }, "quiet"],
    [{ key: "rules.status", op: "set", subject: "V-012", value: "live" }, "loud"],
    [{ key: "rules.status", op: "set", subject: "V-012", value: "shadow" }, "quiet"],
    [{ key: "rules.status", op: "set", subject: "V-002", value: "shadow" }, "refused:never_quiet_rule"],
    [{ key: "rules.status", op: "set", subject: "V-025", value: "shadow" }, "refused:never_quiet_rule"],
    [{ key: "rules.status", op: "unset", subject: "V-012" }, "loud", { "V-012": "shadow" }],
    [{ key: "rules.status", op: "unset", subject: "V-012" }, "quiet", { "V-012": "live" }],
    [{ key: "digest.min_severity", op: "set", value: "medium" }, "loud"],
    [{ key: "digest.min_severity", op: "set", value: "critical" }, "quiet"],
    [{ key: "llm.enabled", op: "set", value: true }, "root+long", false],
    [{ key: "llm.enabled", op: "set", value: false }, "restraint"],
    [{ key: "kubernetes.configmap_values", op: "set", value: "off" }, "quiet"],
    [{ key: "kubernetes.configmap_values", op: "set", value: "names-only" }, "loud", "off"],
    [{ key: "guardduty.optional_protections", op: "set", value: "ignore" }, "quiet"],
    [{ key: "guardduty.empty_region_exceptions", op: "add", value: "123456789012:eu-west-1" }, "quiet"],
    [{ key: "guardduty.optional_protections", op: "set", value: "report" }, "loud", "ignore"],
    [{ key: "agent.standing_rules", op: "add", value: "Never touch prod." }, "root"],
    [{ key: "agent.standing_rules", op: "remove", value: "x" }, "root", ["x"]],
    [{ key: "cognito.pools", op: "set", subject: "eu-west-1_AbCdE1", value: { self_signup: true } }, "quiet"],
    [{ key: "revocations", op: "add", value: GOOD.revocations?.[0] }, "loud"],
    [{ key: "revocations", op: "remove", value: GOOD.revocations?.[0] }, "quiet", GOOD.revocations as Json],
    [{ key: "dns.providers", op: "add", value: "route53" }, "refused:bad_value"],
    [{ key: "assets.sensitive_buckets", op: "add", value: "vault-data" }, "loud"],
    [{ key: "assets.sensitive_buckets", op: "remove", value: "vault-data" }, "quiet", ["vault-data"]],
    [{ key: "assets.public_by_design", op: "add", value: "site" }, "quiet"],
    [{ key: "assets.public_by_design", op: "remove", value: "site" }, "loud", ["site"]],
    [{ key: "assets.signing_apis", op: "add", value: GOOD["assets.signing_apis"]?.[0] }, "loud"],
    [
      { key: "assets.classes", op: "remove", value: GOOD["assets.classes"]?.[1] },
      "quiet",
      [GOOD["assets.classes"]?.[1] as Json],
    ],
    [{ key: "network.org_egress_cidrs", op: "add", value: "10.0.0.0/8" }, "quiet"],
    [{ key: "network.org_egress_cidrs", op: "remove", value: "10.0.0.0/8" }, "loud", ["10.0.0.0/8"]],
    [{ key: "allowlists.deployer_principals", op: "add", value: "arn:aws:iam::*:role/deploy" }, "quiet"],
    [
      { key: "allowlists.cluster_admins", op: "remove", value: GOOD["allowlists.cluster_admins"]?.[0] },
      "loud",
      GOOD["allowlists.cluster_admins"] as Json,
    ],
    [{ key: "allowlists.image_registries", op: "add", value: "r.example" }, "quiet"],
    [{ key: "allowlists.image_registries", op: "remove", value: "r.example" }, "loud", ["r.example", "s.example"]],
    [{ key: "allowlists.image_registries", op: "remove", value: "r.example" }, "quiet", ["r.example"]],
    [{ key: "allowlists.cdn_provider", op: "set", value: "fastly" }, "quiet"],
  ];
  for (const [change, want, before] of cases) {
    it(`${change.key} ${change.op} ${JSON.stringify(change.subject ?? change.value)} from ${JSON.stringify(before ?? "default")} is ${want}`, () => {
      expect(classOf(change, before)).toBe(want);
    });
  }

  // No value can be walked quieter by one-keeper steps: for every change and its exact reverse, at most one of the
  // two is loud or restraint, unless the pair is restraint off and root on.
  it("never lets a change and its reverse both take a one-keeper class", () => {
    const oneKeeper = (c: string) => c === "loud" || c === "restraint";
    let pairs = 0;
    for (const [key, items] of Object.entries(GOOD)) {
      const row = POLICY_KEY_TABLE[key];
      if (row === undefined) continue;
      const base = POLICY_DEFAULTS[key] as Json;
      for (const item of items) {
        let there: Record<string, unknown>;
        let back: Record<string, unknown>;
        if (row.shape === "list") {
          there = { key, op: "add", value: item };
          back = { key, op: "remove", value: item };
        } else {
          there = { key, op: "set", value: item };
          back = { key, op: "set", value: base };
        }
        const v = evaluateChange(there, base);
        if (!v.ok) continue;
        const w = evaluateChange(back, v.after);
        expect(w.ok).toBe(true);
        if (!w.ok) continue;
        pairs += 1;
        expect(oneKeeper(v.class) && oneKeeper(w.class)).toBe(false);
      }
    }
    expect(pairs).toBeGreaterThan(20);
  });
});

describe("every row classes both directions of every change", () => {
  // Facts that let a scope change through, and a record time a pause can be bounded by.
  const at = fromLastModified(Date.UTC(2026, 9, 20));
  const ctx = {
    at_ms: at,
    scope: {
      hub_account_id: "111111111111",
      own_cluster_arn: "arn:aws:eks:us-east-1:111111111111:cluster/home",
      held_accounts: [],
      held_clusters: [],
    },
  };
  const VERDICTS: readonly string[] = ["restraint", "loud", "quiet", "access", "root"];
  const corpus: Record<string, Json[]> = { ...GOOD, ...WHEN_AND_SPEND, ...PRICES };
  // A map row's samples are subject and value.
  const MAPS: Record<string, [string, Json][]> = {
    "rules.status": [
      ["V-012", "live"],
      ["V-012", "shadow"],
    ],
    "agents.models": [
      ["lead", "anthropic.claude-opus-4-5-20251101-v1:0"],
      ["hunt", "anthropic.claude-opus-4-5-20251101-v1:0"],
      ["refuter", "off"],
      ["triage", "openai.gpt-oss-120b-1:0"],
    ],
    "cognito.pools": [["eu-west-1_AbCdE1", { self_signup: true }]],
  };
  const NEW_KEYS = [
    ...POLICY_AREAS.watch.map((r) => r.key),
    ...POLICY_AREAS.notify.map((r) => r.key).filter((k) => k !== "digest.min_severity" && k !== "agent.standing_rules"),
    ...POLICY_AREAS.intel.map((r) => r.key).filter((k) => k !== "llm.enabled" && k !== "agents.model_target"),
  ];

  function judge(change: Record<string, unknown>, before: Json): { verdict: string; after?: Json } {
    const v = evaluateChange(change, before, ctx);
    if (v.ok) {
      expect(VERDICTS).toContain(v.class);
      return { verdict: v.class, after: v.after };
    }
    expect(POLICY_REFUSALS).toContain(v.reason);
    return { verdict: `refused:${v.reason}` };
  }

  // Thirty, intel.advisories.fetch and two SBOM export rows and notify.vuln_ids.
  it("has thirty-four new keys, each with samples", () => {
    expect(NEW_KEYS).toHaveLength(34);
    for (const k of NEW_KEYS) expect(Object.hasOwn(corpus, k) || Object.hasOwn(MAPS, k), k).toBe(true);
  });

  for (const key of POLICY_KEYS.filter((k) => Object.hasOwn(corpus, k) || Object.hasOwn(MAPS, k))) {
    it(`${key}: there and back, each a class or a refusal word, never undefined`, () => {
      const row = POLICY_KEY_TABLE[key] as (typeof POLICY_KEY_TABLE)[string];
      const base = POLICY_DEFAULTS[key] as Json;
      let judged = 0;
      const pairs: [Record<string, unknown>, (after: Json) => Record<string, unknown>][] = [];
      if (row.shape === "map") {
        for (const [subject, value] of MAPS[key] ?? []) {
          pairs.push([{ key, op: "set", subject, value }, () => ({ key, op: "unset", subject })]);
        }
      } else {
        for (const item of corpus[key] ?? []) {
          const held = row.shape === "list" && (base as Json[]).includes(item);
          if (held) pairs.push([{ key, op: "remove", value: item }, () => ({ key, op: "add", value: item })]);
          else if (row.shape === "list")
            pairs.push([{ key, op: "add", value: item }, () => ({ key, op: "remove", value: item })]);
          else pairs.push([{ key, op: "set", value: item }, () => ({ key, op: "set", value: base })]);
        }
      }
      for (const [there, back] of pairs) {
        const t = judge(there, base);
        expect(t.verdict).not.toBe("refused:no_change");
        judged += 1;
        if (t.after === undefined) continue;
        const b = judge(back(t.after), t.after);
        expect(b.verdict.startsWith("refused:"), `${key} back`).toBe(false);
        judged += 1;
      }
      expect(judged).toBeGreaterThan(0);
    });
  }
});

describe("the org egress floor", () => {
  it("refuses a range wider than /8 for IPv4 or /24 for IPv6, and admits the floor itself", () => {
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "10.0.0.0/7" })).toBe("refused:cidr_too_wide");
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "0.0.0.0/0" })).toBe("refused:cidr_too_wide");
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "2001:db8::/23" })).toBe(
      "refused:cidr_too_wide",
    );
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "::/0" })).toBe("refused:cidr_too_wide");
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "10.0.0.0/8" })).toBe("quiet");
    expect(classOf({ key: "network.org_egress_cidrs", op: "add", value: "2001:db8::/24" })).toBe("quiet");
  });

  it("still lets a wide range already held be removed", () => {
    expect(classOf({ key: "network.org_egress_cidrs", op: "remove", value: "0.0.0.0/0" }, ["0.0.0.0/0"])).toBe("loud");
  });
});

describe("refusals", () => {
  it("are fixed words, obs_cardinality among them", () => {
    expect(POLICY_REFUSALS).toContain("obs_cardinality");
    expect(new Set(POLICY_REFUSALS).size).toBe(POLICY_REFUSALS.length);
  });

  it.each([
    [{ key: "notify.targets", op: "add", value: "x" }, "unknown_key"],
    [{ key: "__proto__", op: "set", value: 1 }, "unknown_key"],
    [{ key: "rules.packs", op: "set", value: ["core"] }, "bad_op"],
    [{ key: "digest.min_severity", op: "add", value: "high" }, "bad_op"],
    [{ key: "digest.min_severity", op: "set", value: "high", extra: 1 }, "bad_change"],
    [{ key: "digest.min_severity", op: "set" }, "bad_value"],
    [{ key: "digest.min_severity", op: "set", value: "high" }, "no_change"],
    [{ key: "digest.min_severity", op: "set", subject: "x", value: "medium" }, "bad_subject"],
    [{ key: "rules.status", op: "set", value: "live" }, "bad_subject"],
    [{ key: "rules.status", op: "unset", subject: "V-012" }, "no_change"],
    [{ key: "rules.status", op: "unset", subject: "V-012", value: "live" }, "bad_value"],
    [{ key: "rules.packs", op: "add", value: "core" }, "no_change"],
    [{ key: "rules.packs", op: "remove", value: "edge" }, "no_change"],
    [{ key: "rules.shadow_days", op: "set", value: 1.5 }, "bad_value"],
  ])("%j is refused as %s", (change, reason) => {
    expect(classOf(change)).toBe(`refused:${reason}`);
  });

  it("refuses a second entry for one identity, and a list past its size", () => {
    const e = GOOD["allowlists.dormant_by_design"]?.[0] as Record<string, Json>;
    const twin = { ...e, reason: "again" };
    expect(classOf({ key: "allowlists.dormant_by_design", op: "add", value: twin }, [e])).toBe("refused:bad_value");
    const twenty = Array.from({ length: 20 }, (_, i) => `rule ${i}`);
    expect(classOf({ key: "agent.standing_rules", op: "add", value: "one more" }, twenty)).toBe("refused:too_many");
  });

  it("throws when the value before is one the row cannot hold", () => {
    expect(() => evaluateChange({ key: "rules.packs", op: "add", value: "edge" }, ["nope"])).toThrow(RangeError);
  });
});

describe("value hashes", () => {
  it("are SHA-256 of the canonical text, before and after", () => {
    const v = evaluateChange(
      { key: "rules.status", op: "set", subject: "V-012", value: "live" },
      { "V-001": "shadow" },
    );
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    const hex = (x: unknown) => createHash("sha256").update(canon(x)).digest("hex");
    expect(v.before_sha256).toBe(hex({ "V-001": "shadow" }));
    expect(v.after_sha256).toBe(hex({ "V-001": "shadow", "V-012": "live" }));
    expect(valueSha256(["core"])).toBe(hex(["core"]));
  });
});

describe("quiet decays, loud persists", () => {
  const at = fromLastModified(Date.UTC(2026, 9, 9));
  const day = 86_400_000;
  it("replays active changes over the default and drops an expired one", () => {
    const quiet = {
      change: { key: "allowlists.cdn_provider", op: "set" as const, value: "fastly" },
      class: "quiet" as const,
      expires_ms: at + day,
    };
    expect(replayKey("allowlists.cdn_provider", [quiet], at).value).toBe("fastly");
    const lapsed = { ...quiet, expires_ms: at };
    expect(replayKey("allowlists.cdn_provider", [lapsed], at)).toEqual({
      value: "none",
      applied: 0,
      expired: 1,
      moot: 0,
    });
  });

  it("keeps a loud change and skips a reversal that no longer applies", () => {
    const add = {
      change: { key: "network.org_egress_cidrs", op: "add" as const, value: "10.0.0.0/8" },
      class: "quiet" as const,
      expires_ms: at - 1,
    };
    const rm = {
      change: { key: "network.org_egress_cidrs", op: "remove" as const, value: "10.0.0.0/8" },
      class: "loud" as const,
    };
    const loud = { change: { key: "rules.packs", op: "add" as const, value: "edge" }, class: "loud" as const };
    expect(replayKey("network.org_egress_cidrs", [add, rm], at)).toEqual({
      value: [],
      applied: 0,
      expired: 1,
      moot: 1,
    });
    expect(replayKey("rules.packs", [loud], at).value).toEqual(["core", "edge"]);
  });

  it("refuses a change for another key", () => {
    expect(() =>
      replayKey("rules.packs", [{ change: { key: "llm.enabled", op: "set", value: false }, class: "loud" }], at),
    ).toThrow();
  });

  // A change is judged again against the value it replays over. A loud set made while
  // a quiet one was live must not outlive the quiet one as a permanent quieting of the default.
  for (const [key, quietValue, loudValue] of [
    ["rules.shadow_days", 90, 30],
    ["rules.precision_bar", 1000, 970],
  ] as const) {
    it(`drops a loud set on ${key} that replays as quiet once the quiet change under it expires`, () => {
      const base = replayKey(key, [], at).value;
      const qv = quietValue;
      const lv = loudValue;
      const a = evaluateChange({ key, op: "set", value: qv }, base);
      expect(a.ok && a.class).toBe("quiet");
      const b = evaluateChange({ key, op: "set", value: lv }, a.ok ? a.after : base);
      expect(b.ok && b.class).toBe("loud");
      const again = evaluateChange({ key, op: "set", value: lv }, base);
      expect(again.ok && again.class).toBe("quiet");
      const changes = [
        { change: { key, op: "set" as const, value: qv }, class: "quiet" as const, expires_ms: at + day },
        { change: { key, op: "set" as const, value: lv }, class: "loud" as const },
      ];
      expect(replayKey(key, changes, at).value).toEqual(lv);
      expect(replayKey(key, changes, fromLastModified(at + 2 * day))).toEqual({
        value: base,
        applied: 0,
        expired: 1,
        moot: 1,
      });
    });
  }

  it("still applies a loud change that is loud against the replayed value", () => {
    const loud = { change: { key: "rules.shadow_days", op: "set" as const, value: 3 }, class: "loud" as const };
    expect(replayKey("rules.shadow_days", [loud], at)).toEqual({ value: 3, applied: 1, expired: 0, moot: 0 });
  });

  it("requires expires on quiet and refuses it on loud", () => {
    expect(checkPolicyExpiry("quiet", false)).toBe("expires_required");
    expect(checkPolicyExpiry("quiet", true)).toBeNull();
    expect(checkPolicyExpiry("loud", true)).toBe("expires_refused");
    expect(checkPolicyExpiry("loud", false)).toBeNull();
    expect(checkPolicyExpiry("root", true)).toBeNull();
  });
});

describe("license", () => {
  it("is needed unless restraint", () => {
    expect(policyLicenseNeed({}, "restraint")).toBe("none");
    for (const c of ["loud", "quiet", "access", "root"] as const) expect(policyLicenseNeed({}, c)).toBe("license");
  });
  it("is not needed to narrow a license-exempt row, and still needed to widen one", () => {
    const row = { license_exempt_narrowing: true as const };
    expect(policyLicenseNeed(row, "quiet")).toBe("none");
    expect(policyLicenseNeed(row, "restraint")).toBe("none");
    expect(policyLicenseNeed(row, "access")).toBe("license");
    expect(policyLicenseNeed(row, "loud")).toBe("license");
  });
});

describe("the never-quiet list (C32)", () => {
  it("is generated: every self code, every meta rule and the named rules", () => {
    const catalog = parseCatalog(readFileSync(catalogPath(), "utf8"));
    const meta = catalog.rules.filter((r) => r.mode.includes("meta")).map((r) => r.id);
    const rules = [...new Set([...meta, "V-002", "V-016", "V-024", "V-025"])].sort();
    const want = { version: 1, rules, self_codes: [...neverQuietSelfCodes()] };
    // On a failure, regenerate kernel/data/never-quiet.json as `want`.
    expect(neverQuietFile).toEqual(want);
    expect(NEVER_QUIET.self_codes).toEqual(want.self_codes);
  });

  it("answers for rules and codes", () => {
    expect(isNeverQuiet("V-016")).toBe(true);
    expect(isNeverQuiet("CLOCK_SKEW")).toBe(true);
    expect(isNeverQuiet("V-012")).toBe(false);
    expect(isNeverQuiet(undefined)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The observability rows

const SHA_A = "a".repeat(64);
const SHA_B = "b".repeat(64);
const TARGET = (over: Record<string, Json> = {}): Json => ({
  id: "x-02",
  sink: "files",
  formats: ["jsonl"],
  content: ["findings"],
  min_severity: "high",
  text_mode: "ids_only",
  ...over,
});
const ALL_FAMILIES = { families: ["detail", "estate", "defend"], health_json: true };
const OTLP_ON = { signals: ["metrics", "traces"], endpoint_sha256: SHA_A };

describe("observability rows: classes both ways", () => {
  const cases: [Record<string, unknown>, string, Json?][] = [
    [{ key: "observe.endpoint", op: "set", value: { families: ["detail"], health_json: false } }, "access"],
    [{ key: "observe.endpoint", op: "set", value: { families: [], health_json: true } }, "access"],
    [{ key: "observe.endpoint", op: "set", value: { families: ["detail"], health_json: true } }, "quiet", ALL_FAMILIES],
    [{ key: "observe.endpoint", op: "set", value: { families: [], health_json: false } }, "quiet", ALL_FAMILIES],
    [
      { key: "observe.endpoint", op: "set", value: { families: ["estate"], health_json: false } },
      "refused:split_change",
      { families: ["detail"], health_json: false },
    ],
    [
      { key: "observe.labels", op: "set", value: { scope: "none", rules: false, orders: false } },
      "quiet",
      {
        scope: "account",
        rules: false,
        orders: false,
      },
    ],
    [
      { key: "observe.labels", op: "set", value: { scope: "account", rules: false, orders: false } },
      "quiet",
      { scope: "account_region", rules: false, orders: false },
    ],
    [
      { key: "observe.labels", op: "set", value: { scope: "none", rules: true, orders: false } },
      "refused:split_change",
      { scope: "account", rules: false, orders: false },
    ],
    [{ key: "observe.emf", op: "set", value: "summary" }, "access"],
    [{ key: "observe.emf", op: "set", value: "detailed" }, "access", "summary"],
    [{ key: "observe.emf", op: "set", value: "summary" }, "quiet", "detailed"],
    [{ key: "observe.emf", op: "set", value: "off" }, "quiet", "summary"],
    [{ key: "observe.otlp", op: "set", value: OTLP_ON }, "access"],
    [{ key: "observe.otlp", op: "set", value: { ...OTLP_ON, endpoint_sha256: SHA_B } }, "access", OTLP_ON],
    [{ key: "observe.otlp", op: "set", value: { signals: ["metrics"], endpoint_sha256: SHA_A } }, "quiet", OTLP_ON],
    [{ key: "observe.otlp", op: "set", value: { signals: [], endpoint_sha256: null } }, "quiet", OTLP_ON],
    [
      { key: "observe.otlp", op: "set", value: { signals: ["metrics"], endpoint_sha256: SHA_B } },
      "refused:split_change",
      OTLP_ON,
    ],
    [
      { key: "observe.otlp", op: "set", value: { signals: ["metrics", "logs"], endpoint_sha256: SHA_A } },
      "refused:split_change",
      OTLP_ON,
    ],
    [{ key: "observe.log_level", op: "set", value: "debug" }, "access"],
    [{ key: "observe.log_level", op: "set", value: "info" }, "restraint", "debug"],
    [{ key: "observe.slo", op: "set", subject: "completeness", value: 990 }, "loud"],
    [{ key: "observe.slo", op: "set", subject: "completeness", value: 970 }, "loud"],
    [{ key: "observe.slo", op: "set", subject: "completeness", value: 900 }, "quiet"],
    [{ key: "observe.slo", op: "unset", subject: "cadence" }, "quiet", { cadence: 999 }],
    [{ key: "observe.slo", op: "unset", subject: "cadence" }, "loud", { cadence: 900 }],
    [{ key: "observe.unit_prices", op: "add", value: PRICES["observe.unit_prices"]?.[0] }, "loud"],
    [
      { key: "observe.unit_prices", op: "remove", value: PRICES["observe.unit_prices"]?.[0] },
      "loud",
      PRICES["observe.unit_prices"] as Json,
    ],
    [{ key: "export.targets", op: "add", value: TARGET() }, "loud"],
    [{ key: "export.targets", op: "add", value: TARGET({ sink: "securityhub", formats: ["asff"] }) }, "access"],
    [{ key: "export.targets", op: "add", value: TARGET({ sink: "eventbridge" }) }, "access"],
    [{ key: "export.targets", op: "add", value: TARGET({ text_mode: "escaped" }) }, "root"],
    [{ key: "export.targets", op: "remove", value: TARGET() }, "quiet", [TARGET()]],
    [{ key: "export.targets", op: "add", value: TARGET({ min_severity: "low" }) }, "refused:bad_value", [TARGET()]],
  ];
  for (const [change, want, before] of cases) {
    it(`${change.key} ${change.op} ${JSON.stringify(change.subject ?? change.value)} from ${JSON.stringify(before ?? "default")} is ${want}`, () => {
      expect(classOf(change, before)).toBe(want);
    });
  }

  it("never lets one keeper walk an observe or export value narrower and back without a quiet record", () => {
    for (const key of POLICY_KEYS.filter((k) => /^(observe|export)\./.test(k) && k !== "observe.unit_prices")) {
      for (const item of GOOD[key] ?? []) {
        const row = POLICY_KEY_TABLE[key];
        const base = POLICY_DEFAULTS[key] as Json;
        const there = row?.shape === "list" ? { key, op: "add", value: item } : { key, op: "set", value: item };
        const v = evaluateChange(there, base, {
          obs_scope: { accounts: 3, regions: 2, clusters: 1, rules: 50, orders: 2 },
        });
        expect(v.ok, key).toBe(true);
        if (!v.ok) continue;
        expect(["access", "loud", "root"], key).toContain(v.class);
        const back = row?.shape === "list" ? { key, op: "remove", value: item } : { key, op: "set", value: base };
        const w = evaluateChange(back, v.after);
        expect(w.ok && w.class, key).toBe(key === "observe.log_level" ? "restraint" : "quiet");
      }
    }
  });

  it("covers every observe and export row in the corpora", () => {
    for (const k of POLICY_KEYS.filter((x) => /^(observe|export)\./.test(x))) {
      expect(Object.hasOwn(GOOD, k) || Object.hasOwn(PRICES, k) || k === "observe.slo", k).toBe(true);
    }
  });

  it("holds the kernel's service-level targets equal to the release's thresholds", () => {
    expect(Object.keys(SLO_TARGETS).sort()).toEqual([...LABEL_DOMAINS.slo].sort());
    for (const [slo, permille] of Object.entries(SLO_TARGETS)) {
      const row = THRESHOLDS.find((t) => t.id === `slo.${slo}.target`);
      expect(row, slo).toBeDefined();
      expect(Math.round((row?.value ?? 0) * 1000), slo).toBe(permille);
    }
  });

  it("defaults every observe and export key to off", () => {
    expect(POLICY_DEFAULTS["observe.endpoint"]).toEqual({ families: [], health_json: false });
    expect(POLICY_DEFAULTS["observe.labels"]).toEqual({ scope: "none", rules: false, orders: false });
    expect(POLICY_DEFAULTS["observe.emf"]).toBe("off");
    expect(POLICY_DEFAULTS["observe.otlp"]).toEqual({ signals: [], endpoint_sha256: null });
    expect(POLICY_DEFAULTS["observe.log_level"]).toBe("info");
    expect(POLICY_DEFAULTS["observe.slo"]).toEqual({});
    expect(POLICY_DEFAULTS["observe.unit_prices"]).toEqual([]);
    expect(POLICY_DEFAULTS["export.targets"]).toEqual([]);
  });
});

describe("observability rows: expiry bounds", () => {
  const expiresOf = (change: Record<string, unknown>, before?: Json) => {
    const v = evaluateChange(change, before ?? (POLICY_DEFAULTS[change.key as string] as Json));
    if (!v.ok) throw new Error(v.reason);
    return { cls: v.class, rule: v.expires };
  };

  it("bounds narrowing an observe or export row to 365 days", () => {
    const { cls, rule } = expiresOf({ key: "observe.emf", op: "set", value: "off" }, "summary");
    expect(rule).toEqual({ required: true, max_s: OBS_QUIET_MAX_S });
    expect(checkPolicyExpiry(cls, true, rule, OBS_QUIET_MAX_S)).toBeNull();
    expect(checkPolicyExpiry(cls, true, rule, OBS_QUIET_MAX_S + 1)).toBe("expires_too_long");
    expect(checkPolicyExpiry(cls, false, rule, null)).toBe("expires_required");
    const rm = expiresOf({ key: "export.targets", op: "remove", value: TARGET() }, [TARGET()]);
    expect(rm.rule).toEqual({ required: true, max_s: OBS_QUIET_MAX_S });
  });

  it("bounds a looser service level to 180 days", () => {
    const { cls, rule } = expiresOf({ key: "observe.slo", op: "set", subject: "freshness", value: 900 });
    expect(cls).toBe("quiet");
    expect(checkPolicyExpiry(cls, true, rule, SLO_LOOSER_MAX_S)).toBeNull();
    expect(checkPolicyExpiry(cls, true, rule, SLO_LOOSER_MAX_S + 1)).toBe("expires_too_long");
  });

  it("requires debug logging and escaped exports to end within 24 hours", () => {
    for (const [change, before] of [
      [{ key: "observe.log_level", op: "set", value: "debug" }, undefined],
      [{ key: "export.targets", op: "add", value: TARGET({ text_mode: "escaped" }) }, undefined],
    ] as const) {
      const { cls, rule } = expiresOf(change, before);
      expect(rule).toEqual({ required: true, max_s: DEBUG_MAX_S });
      expect(checkPolicyExpiry(cls, false, rule, null)).toBe("expires_required");
      expect(checkPolicyExpiry(cls, true, rule, DEBUG_MAX_S)).toBeNull();
      expect(checkPolicyExpiry(cls, true, rule, DEBUG_MAX_S + 1)).toBe("expires_too_long");
    }
  });

  it("leaves rows without their own bound as they were", () => {
    const { rule } = expiresOf({ key: "rules.shadow_days", op: "set", value: 14 });
    expect(rule).toBeNull();
    expect(checkPolicyExpiry("quiet", true, null, 10 * OBS_QUIET_MAX_S)).toBeNull();
    expect(checkPolicyExpiry("access", false, null, null)).toBeNull();
  });

  it("lets debug logging decay back to info", () => {
    const at = fromLastModified(Date.UTC(2026, 9, 9));
    const debug = {
      change: { key: "observe.log_level", op: "set" as const, value: "debug" },
      class: "access" as const,
      expires_ms: at + 1000,
    };
    expect(replayKey("observe.log_level", [debug], at).value).toBe("debug");
    expect(replayKey("observe.log_level", [debug], fromLastModified(at + 1000)).value).toBe("info");
  });
});

describe("observability rows: obs_cardinality", () => {
  it("prices each opt-in from obs-series.json as the catalog does", () => {
    for (const mode of ["scope_account", "scope_account_region", "rules", "orders"] as const) {
      const ref = { rules: 0, orders: 0, ...REFERENCE_SCOPE };
      expect(optInSeries(mode, ref), mode).toBe(optInExtra(mode, REFERENCE_SCOPE));
      expect(optInSeries(mode, MAX_PRICED_SCOPE), mode).toBeGreaterThan(optInCeiling(mode));
    }
  });

  it("refuses widening labels when no signed scope reaches the kernel (priced at the largest scope)", () => {
    for (const value of [
      { scope: "account", rules: false, orders: false },
      { scope: "account_region", rules: false, orders: false },
      { scope: "none", rules: true, orders: false },
      { scope: "none", rules: false, orders: true },
    ]) {
      expect(classOf({ key: "observe.labels", op: "set", value })).toBe("refused:obs_cardinality");
    }
  });

  it("admits an opt-in within its ceiling at a signed scope and refuses one past it", () => {
    const small = { accounts: 5, regions: 4, clusters: 1, rules: 100, orders: 3 };
    const wide = { scope: "account_region", rules: true, orders: true };
    const v = evaluateChange(
      { key: "observe.labels", op: "set", value: wide },
      POLICY_DEFAULTS["observe.labels"] as Json,
      {
        obs_scope: small,
      },
    );
    expect(v.ok && v.class).toBe("access");
    expect(obsLabelSeries(wide, small).within).toBe(true);
    const ceiling = optInCeiling("scope_account");
    const perAccount = optInSeries("scope_account", { ...small, accounts: 1 });
    const over = { ...small, accounts: Math.floor(ceiling / perAccount) + 1 };
    const w = evaluateChange(
      { key: "observe.labels", op: "set", value: { scope: "account", rules: false, orders: false } },
      POLICY_DEFAULTS["observe.labels"] as Json,
      { obs_scope: over },
    );
    expect(w.ok ? w.class : w.reason).toBe("obs_cardinality");
  });

  it("never prices narrowing, nor an opt-in admitted before", () => {
    const v = evaluateChange(
      { key: "observe.labels", op: "set", value: { scope: "none", rules: false, orders: false } },
      { scope: "account_region", rules: true, orders: true },
    );
    expect(v.ok && v.class).toBe("quiet");
    const w = evaluateChange(
      { key: "observe.labels", op: "set", value: { scope: "account", rules: true, orders: false } },
      { scope: "account_region", rules: true, orders: false },
    );
    expect(w.ok && w.class).toBe("quiet");
  });

  it("is not judged again on replay, so an admitted record keeps its place", () => {
    const at = fromLastModified(Date.UTC(2026, 9, 9));
    const value = { scope: "account", rules: false, orders: false };
    const r = replayKey(
      "observe.labels",
      [{ change: { key: "observe.labels", op: "set", value }, class: "access" }],
      at,
    );
    expect(r.value).toEqual(value);
  });
});

describe("observability rows: license", () => {
  it("lets any observe or export row be narrowed unlicensed, and widened only with a license", () => {
    for (const key of POLICY_KEYS.filter((k) => /^(observe|export)\./.test(k))) {
      const row = POLICY_KEY_TABLE[key] as never;
      expect(policyLicenseNeed(row, "quiet"), key).toBe("none");
      expect(policyLicenseNeed(row, "restraint"), key).toBe("none");
      for (const c of ["loud", "access", "root"] as const) expect(policyLicenseNeed(row, c), key).toBe("license");
    }
  });
});

describe("observability rows: signer words", () => {
  it("give every observe and export row words for each class it can take", () => {
    const need: Record<string, string[]> = {
      "observe.endpoint": ["access", "quiet"],
      "observe.labels": ["access", "quiet"],
      "observe.emf": ["access:summary", "access:detailed", "quiet"],
      "observe.otlp": ["access", "quiet"],
      "observe.log_level": ["access", "restraint"],
      "observe.slo": ["loud", "quiet"],
      "observe.unit_prices": ["loud"],
      "export.targets": ["loud:files", "access:securityhub", "access:eventbridge", "root", "quiet"],
    };
    for (const [key, classes] of Object.entries(need)) {
      expect(Object.keys(POLICY_KEY_TABLE[key]?.words ?? {}).sort(), key).toEqual([...classes].sort());
    }
  });

  it("carry the forwarding sentence on every change that adds a reader, and only there", () => {
    for (const key of POLICY_KEYS.filter((k) => /^(observe|export)\./.test(k))) {
      for (const [w, words] of Object.entries(POLICY_KEY_TABLE[key]?.words ?? {})) {
        const addsReader = w.startsWith("access") || w === "root";
        expect(words.includes(FORWARDING_SENTENCE), `${key} ${w}`).toBe(addsReader);
      }
    }
  });

  it("name the Security Hub fan-out and what detailed metrics reveal", () => {
    expect(POLICY_KEY_TABLE["export.targets"]?.words?.["access:securityhub"]).toMatch(/default bus.*administrator/);
    expect(POLICY_KEY_TABLE["observe.emf"]?.words?.["access:detailed"]).toMatch(/investigation and detection activity/);
  });
});
