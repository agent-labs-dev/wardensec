import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { bucket as feedBucket } from "../../advisories/__fixtures__/bucket.js";
import { advisory, feedTrust, memoryObjects } from "../../advisories/__fixtures__/feed.js";
import { identityOf, type RecordLine } from "../../advisories/format.js";
import { CHECKED_SENTENCE, fixSpecOf } from "../../agent/jobs/vulns.js";
import type { ConverseInput, ConverseReply } from "../../awslite/svc/bedrock-runtime.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { createObsLogger } from "../../log.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { AgentsResult } from "../../model/agents-result.js";
import { ModelsLock } from "../../model/config.js";
import { stateKeys } from "../../model/index.js";
import { OpenState } from "../../vulns/open.js";
import { vulnPageModel } from "../../vulns/page-model.js";
import { VulnInventoryDoc, VulnViewDoc } from "../../vulns/read.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
  T0,
} from "../__fixtures__/estate.js";
import { compositionOf } from "../composition.js";
import { ALWAYS_DUE, runLifecycle } from "../lifecycle.js";
import { vulnFixSentence } from "../live-snapshot.js";
import { buildStages } from "../stages.js";
import type { FollowupPorts } from "./followup.js";
import { withVulnFix } from "./step.js";

// on the production run path: the real vulns step matches a KEV-listed advisory on the estate's RDS engine, the unit is
// Fix now, and the agents step INVESTIGATE looks at it with code's canned questions, at most five a day; the card shows
// the sentence code wrote, and a HARDEN row naming a vulnerability template carries the typed fix.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK_TEXT = readFileSync(`${ROOT}models.lock`, "utf8");
const LOCK = ModelsLock.parse(JSON.parse(LOCK_TEXT));
const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });
const MODELS = {
  lead: callIdOf(LOCK, "lead"),
  triage: callIdOf(LOCK, "triage"),
  hunt: callIdOf(LOCK, "hunt"),
  refuter: callIdOf(LOCK, "refuter"),
};
const NO_READS: FollowupPorts = {
  lookupEvents: () => Promise.resolve({ events: [] }),
  insights: () => Promise.reject(new Error("FOLLOWUP_NOT_WIRED")),
  iamEntity: () => Promise.resolve({ evidence: [] }),
  simulate: () => Promise.resolve({ evidence: [] }),
  sweepCache: () => ({ evidence: [] }),
  storedEvents: () => [],
  lookupSlack: () => 0,
  keyed: (v) => v,
};
const reply = (): ConverseReply => ({
  turn: { queries: [], reads: [], claims: [], done: true },
  turnStatus: "ok",
  turnId: "tu1",
  stopReason: "tool_use",
  usage: { inputTokens: 10, outputTokens: 4, totalTokens: 14, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
  latencyMs: 1,
  attempts: 1,
  requestId: null,
});

const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const KEV = advisory({
  id: "CVE-2026-5005",
  affects: [
    {
      target: { purl: "pkg:npm/left-pad" },
      ranges: [{ introduced: "0", fixed: "1.3.1" }],
      fixed_sources: ["osv", "nvd"],
    },
  ],
  exploitation: { kev: { added: "2026-09-01", ransomware: false }, refs: [] },
});
// The estate's RDS engine, as AWS reports it, is in a KEV-listed advisory: a confirmed match, so the unit is Fix now.
const ENGINE = advisory({
  id: "CVE-2026-5007",
  affects: [
    {
      target: { aws_engine: "rds/postgres" },
      ranges: [{ introduced: "0", fixed: "99.0" }],
      fixed_sources: ["aws_bulletin"],
    },
  ],
  source: "aws_bulletin",
  exploitation: { kev: { added: "2026-09-01", ransomware: false }, refs: [] },
});
const lines: RecordLine[] = [{ identity: identityOf({ aws_engine: "rds/postgres" }), advisory: ENGINE }];
const files = () => feedBucket({ shards: { "osv-aws": lines }, issued: at(T0 - 600_000) });
const trust = feedTrust();

// The offline estate's database is inside, with no admin path, so its KEV match ranks This week. A managed database's
// network path is not read yet (a platform row has no exposure source in src/run/vulns-reach.ts); this stands in for it
// on the view the rules and the agents read, as it would mark an internet-facing engine, so the unit is Fix now.
// Everything after is production.
function internetFacing(composed: ReturnType<typeof buildStages>): ReturnType<typeof buildStages> {
  const vulns = composed.stages.vulns;
  return {
    ...composed,
    stages: {
      ...composed.stages,
      vulns: async (ctx: Parameters<typeof vulns>[0], a: Parameters<typeof vulns>[1]) => {
        const out = await vulns(ctx, a);
        const c = compositionOf(a);
        if (c.vulns !== null) {
          c.vulns = {
            ...c.vulns,
            items: c.vulns.items.map((i) => ({ ...i, facts: { ...i.facts, exposure: "internet" as const } })),
          };
          // the rules step rebuilds the view after the graph (vulns-view.ts refineVulnView) and nothing yet tells a
          // platform's exposure, so the rebuild would put the honest "unknown" back. This stand-in is that answer for
          // the whole run: with no build to refine from, the rules read the view as marked.
          c.vulnsBuild = null;
        }
        return out;
      },
    },
  };
}

async function run(estate: Estate, index: number) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: LOCK_TEXT, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const signed = { ...config, policy: { ...config.policy, agents: { ...config.policy.agents, models: MODELS } } };
  return await runLifecycle({
    config: signed,
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom(`wr-69-${index}`),
    ...internetFacing(
      buildStages({
        ...estate.deps(index),
        advisories: () => ({ objects: memoryObjects(files()), root: trust.state, baseline: null }),
        agents: {
          converse: () => Promise.resolve(async (_input: ConverseInput) => reply()),
          followup: () => NO_READS,
        },
      }),
    ),
    gate: ALWAYS_DUE,
  });
}

describe("the agents look at Fix-now vulnerabilities", () => {
  it("selects the unit under the day's ceiling, and the card shows the code-run checks", async () => {
    const estate = makeOfflineEstate();
    const looks: number[] = [];
    let first: { run: string; sentence: string; unit: string } | null = null;
    // Six runs in one day: the unit is looked at once a run until the day's five are spent.
    for (let i = 1; i <= 6; i++) {
      const r = await run(estate, i);
      expect(r.state).not.toBe("FAILED");
      const result = AgentsResult.parse(estate.bucket.getJson(stateKeys.agentRun(INSTANCE, r.run_id)));
      looks.push(result.vuln_checks?.length ?? 0);
      const c = result.vuln_checks?.[0];
      if (first === null && c !== undefined) first = { run: r.run_id, sentence: c.sentence, unit: c.unit };
      estate.clock.advance(60 * 60 * 1000);
    }
    expect(looks.reduce((a, b) => a + b, 0)).toBe(5);
    expect(looks[5]).toBe(0);
    if (first === null) throw new Error("a look");
    expect(first.sentence).toMatch(CHECKED_SENTENCE);
    // The card: the page model built from that run's view, with the checks the console reads from the agents record.
    const view = VulnViewDoc.parse(estate.bucket.getJson(stateKeys.vulnsView(INSTANCE, first.run as never)));
    const model = vulnPageModel({
      view,
      inventory: VulnInventoryDoc.parse(estate.bucket.getJson(stateKeys.vulnsInventory(INSTANCE, first.run as never))),
      open: OpenState.parse(estate.bucket.getJson(stateKeys.vulnsOpen(INSTANCE))),
      knowledge: undefined,
      mode: "live",
      now_ms: estate.clock.now(),
      checks: new Map([[first.unit, first.sentence]]),
    });
    const card = model.units.find((u) => u.id === first?.unit);
    expect(card?.band).toBe("fix_now");
    expect(card?.signs_of_use).toBe(first.sentence);
  }, 300_000);
});

describe("the typed fix of a unit", () => {
  const pkg = {
    identity: identityOf({ purl: "pkg:npm/left-pad" }),
    target: "package",
    installed: "1.3.0",
    resource: "arn:aws:lambda:us-east-1:123456789012:function:billing",
    advisory: KEV,
    package: { ecosystem: "npm" as const, name: "left-pad" },
  };
  const now = Date.parse("2026-10-23T00:00:00Z");

  it("names the fixed version the advisories' own ranges and sources give", () => {
    expect(fixSpecOf("package", [pkg], now, identityOf)).toEqual({
      template: "vuln_upgrade_package",
      ecosystem: "npm",
      name: "left-pad",
      to: { ecosystem: "npm", version: "1.3.1" },
    });
    // No fixed version in the advisory: no fix, never a guess.
    const open = advisory({
      id: "CVE-2026-5006",
      affects: [{ target: { purl: "pkg:npm/left-pad" }, ranges: [{ introduced: "0" }], fixed_sources: [] }],
    });
    expect(fixSpecOf("package", [{ ...pkg, advisory: open }], now, identityOf)).toBeNull();
    // An RDS engine moves to the version the matcher printed.
    expect(
      fixSpecOf(
        "engine",
        [
          {
            ...pkg,
            target: "engine",
            fixed: "16.4",
            platform: "rds/postgres",
            resource: "arn:aws:rds:us-east-1:123456789012:db:orders",
          },
        ],
        now,
        identityOf,
      ),
    ).toEqual({ template: "vuln_managed_upgrade", service: "rds", resource: "orders", to_version: "16.4" });
  });

  it("a HARDEN row naming the template carries the typed fields, and the Harden page draws them fenced", () => {
    const spec = fixSpecOf("package", [pkg], now, identityOf);
    const store = {
      findings: new Map([["f/1", { evidence: [{ ref: "e/abc" }] }]]),
    } as never;
    const row = {
      id: "a".repeat(64),
      kind: "posture.fix" as const,
      provenance: "model" as const,
      findings: ["f/1" as never],
      rank: { jewels: 0, internet: false, external_principal: false, exploit: true, oldest: "" as const },
      template: "vuln_upgrade_package",
    };
    const vulns = {
      units: [
        { ref: { key: "k", band: "fix_now" as const, resource: "e/abc" }, id: "00000000", eids: ["e/abc"], fix: spec },
      ],
      done_today: 0,
    };
    const typed = withVulnFix(row as never, store, vulns);
    expect(typed.vuln_fix).toEqual(spec);
    expect(vulnFixSentence(typed.vuln_fix as never)).toEqual([
      "Upgrade ",
      { estate: "left-pad" },
      " to 1.3.1 (npm) and redeploy what runs it.",
    ]);
    // A row whose findings cite no unit with that template keeps no fix fields.
    expect(withVulnFix({ ...row, findings: [] } as never, store, vulns).vuln_fix).toBeUndefined();
  });
});
