import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { evaluateChange, POLICY_DEFAULTS } from "../policykeys.js";
import type { Json } from "../strictjson.js";
import { AGENT_MODEL_ALLOW, AGENT_ROLES, makerOf, refuterSameMaker } from "./intel.js";

// The agents' models, ceilings and proposals, classed both ways.

function classOf(change: Record<string, unknown>, before?: Json): string {
  const b = before ?? (POLICY_DEFAULTS[change.key as string] as Json);
  const v = evaluateChange(change, b);
  if (!v.ok) return `refused:${v.reason}`;
  return v.long ? `${v.class}+long` : v.class;
}

const OPUS = "anthropic.claude-opus-5-5";
const SONNET = "anthropic.claude-sonnet-5-5";
const NOVA = "amazon.nova-pro-v1:0";

describe("the model allow list", () => {
  it("is the release's models.lock, role by role", () => {
    const lock = JSON.parse(readFileSync(join(process.cwd(), "models.lock"), "utf8")) as {
      roles: Record<string, { allow: string[] }>;
    };
    // The attacker class is the Proof swarm's, never an agent role the kernel's policy keys name.
    expect(Object.keys(lock.roles).sort()).toEqual([...AGENT_ROLES, "attacker"].sort());
    expect(AGENT_ROLES as readonly string[]).not.toContain("attacker");
    for (const role of AGENT_ROLES) expect(AGENT_MODEL_ALLOW[role]).toEqual(lock.roles[role]?.allow);
  });

  it("names makers, inference-profile prefixes included", () => {
    expect(makerOf(OPUS)).toBe("anthropic");
    expect(makerOf(`us.${OPUS}`)).toBe("anthropic");
    expect(makerOf("global.openai.gpt-oss-120b-1:0")).toBe("openai");
  });

  it("refuses a refuter whose maker drafts too", () => {
    const sameMaker = { ...AGENT_MODEL_ALLOW, refuter: ["anthropic.claude-haiku-4-5-20251001-v1:0"] };
    expect(refuterSameMaker({}, sameMaker)).toBe(true);
    expect(refuterSameMaker({ refuter: "off" }, sameMaker)).toBe(false);
    expect(refuterSameMaker({})).toBe(false);
    const crossed = { ...AGENT_MODEL_ALLOW, lead: [OPUS, NOVA] };
    expect(refuterSameMaker({ lead: NOVA, refuter: NOVA }, crossed)).toBe(true);
  });
});

describe("agents.models: toward the preferred model loud, away or off root (24 h)", () => {
  const cases: [Record<string, unknown>, string, Json?][] = [
    // The Claude models are chosen by their inference profiles; a profile of the preferred model is it.
    [{ key: "agents.models", op: "set", subject: "hunt", value: `us.${OPUS}` }, "root"],
    [{ key: "agents.models", op: "set", subject: "hunt", value: `eu.${SONNET}` }, "loud", { hunt: `us.${OPUS}` }],
    [{ key: "agents.models", op: "unset", subject: "hunt" }, "loud", { hunt: `us.${OPUS}` }],
    [{ key: "agents.models", op: "set", subject: "hunt", value: SONNET }, "refused:model_needs_profile"],
    // A model some region serves in-region on demand may be chosen by its bare id.
    [{ key: "agents.models", op: "set", subject: "lead", value: OPUS }, "loud"],
    [{ key: "agents.models", op: "set", subject: "lead", value: `global.${OPUS}` }, "root"],
    [{ key: "agents.models", op: "unset", subject: "refuter" }, "loud", { refuter: "off" }],
    [{ key: "agents.models", op: "set", subject: "refuter", value: "off" }, "root"],
    [{ key: "agents.models", op: "set", subject: "refuter", value: NOVA }, "root"],
    [{ key: "agents.models", op: "set", subject: "lead", value: `us.${OPUS}` }, "loud"],
    [{ key: "agents.models", op: "set", subject: "triage", value: NOVA }, "refused:row_out_of_bounds"],
    [{ key: "agents.models", op: "set", subject: "lead", value: "anthropic.claude-unknown" }, "refused:bad_value"],
    [{ key: "agents.models", op: "set", subject: "planner", value: OPUS }, "refused:bad_subject"],
  ];
  for (const [change, want, before] of cases) {
    it(`${String(change.op)} ${String(change.subject)} ${JSON.stringify(change.value ?? null)} is ${want}`, () => {
      expect(classOf(change, before)).toBe(want);
    });
  }
});

describe("agent ceilings", () => {
  const cases: [string, number, string, number?][] = [
    // Lowering spend is restraint (code decides status), raising to twice loud, beyond root; the cost rule on top.
    ["agents.budget.day_usd", 0, "restraint"],
    ["agents.budget.day_usd", 1800, "loud"],
    ["agents.budget.day_usd", 1900, "access"],
    ["agents.budget.day_usd", 3001, "root"],
    ["agents.budget.chat_day_usd", 0, "restraint"],
    ["agents.budget.chat_day_usd", 600, "loud"],
    ["agents.budget.chat_day_usd", 601, "root"],
    // The attack reserve starves attack investigations: lowering it is quiet.
    ["agents.budget.attack_reserve_usd", 1000, "quiet"],
    ["agents.budget.attack_reserve_usd", 3200, "loud"],
    ["agents.budget.attack_reserve_usd", 6000, "access"],
    // Cases and follow-up reads below their defaults are quiet; down to the default restraint.
    ["agents.max_cases", 3, "quiet"],
    ["agents.max_cases", 6, "restraint", 10],
    ["agents.max_cases", 12, "loud"],
    ["agents.max_gb_scanned_day", 2, "quiet"],
    ["agents.max_gb_scanned_day", 10, "loud"],
    ["agents.max_gb_scanned_day", 11, "root"],
  ];
  for (const [key, value, want, before] of cases) {
    it(`${key} to ${value}${before === undefined ? "" : ` from ${before}`} is ${want}`, () => {
      expect(classOf({ key, op: "set", value }, before)).toBe(want);
    });
  }

  it("never lets one keeper take an attack-starving ceiling below its default", () => {
    for (const key of ["agents.budget.attack_reserve_usd", "agents.max_cases", "agents.max_gb_scanned_day"]) {
      const d = POLICY_DEFAULTS[key] as number;
      expect(classOf({ key, op: "set", value: d - 1 })).toBe("quiet");
    }
  });

  it("refuses a value past the row's hard maximum", () => {
    expect(classOf({ key: "agents.max_cases", op: "set", value: 13 })).toBe("refused:bad_value");
    expect(classOf({ key: "agents.budget.day_usd", op: "set", value: 50_001 })).toBe("refused:bad_value");
  });
});

describe("agents.allow_global_profile and agents.proposals", () => {
  it("makes global routing root with the root.long lock, and turning it off restraint", () => {
    expect(classOf({ key: "agents.allow_global_profile", op: "set", value: true })).toBe("root+long");
    expect(classOf({ key: "agents.allow_global_profile", op: "set", value: false }, true)).toBe("restraint");
  });

  it("makes removing a proposal kind restraint and adding one loud", () => {
    expect(classOf({ key: "agents.proposals", op: "remove", value: "suppress" })).toBe("restraint");
    expect(classOf({ key: "agents.proposals", op: "add", value: "suppress" }, ["harden", "lead"])).toBe("loud");
    expect(classOf({ key: "agents.proposals", op: "add", value: "approve" }, [])).toBe("refused:bad_value");
  });
});

// How often the fetch function reads the advisory feed. Less often is quiet, so a keeper's privacy choice is time-boxed
// restraint and never an alarm; more often is loud: the hosts see more requests.
describe("intel.advisories.fetch", () => {
  const set = (value: string) => ({ key: "intel.advisories.fetch", op: "set", value });

  it("defaults to live and holds the four modes only", () => {
    expect(POLICY_DEFAULTS["intel.advisories.fetch"]).toBe("live");
    expect(classOf(set("weekly"))).toMatch(/^refused:/);
    expect(classOf(set(""))).toMatch(/^refused:/);
  });

  it("is quiet to fetch less often and loud to fetch more often", () => {
    expect(classOf(set("hourly"))).toBe("quiet");
    expect(classOf(set("daily"))).toBe("quiet");
    expect(classOf(set("on_request"))).toBe("quiet");
    expect(classOf(set("live"), "daily")).toBe("loud");
    expect(classOf(set("hourly"), "on_request")).toBe("loud");
    expect(classOf(set("daily"), "on_request")).toBe("loud");
  });
});

// The optional SBOM export, the one AWS job Warden starts.
describe("intel.advisories.sbom_export and sbom_admin_account", () => {
  it("is off and names the hub by default", () => {
    expect(POLICY_DEFAULTS["intel.advisories.sbom_export"]).toBe(false);
    expect(POLICY_DEFAULTS["intel.advisories.sbom_admin_account"]).toBe("");
  });

  it("is loud to turn on and quiet to turn off; root to move into a member, loud back to the hub", () => {
    expect(classOf({ key: "intel.advisories.sbom_export", op: "set", value: true })).toBe("loud");
    expect(classOf({ key: "intel.advisories.sbom_export", op: "set", value: false }, true)).toBe("quiet");
    expect(classOf({ key: "intel.advisories.sbom_admin_account", op: "set", value: "210987654321" })).toBe("root");
    expect(classOf({ key: "intel.advisories.sbom_admin_account", op: "set", value: "" }, "210987654321")).toBe("loud");
    expect(classOf({ key: "intel.advisories.sbom_admin_account", op: "set", value: "2109" })).toMatch(/^refused:/);
  });
});
