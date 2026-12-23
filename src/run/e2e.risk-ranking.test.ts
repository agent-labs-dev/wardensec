import { describe, expect, it, vi } from "vitest";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { consoleHarness, VIEWER } from "../console/__fixtures__/signing.js";
import { liveSourceOf } from "../console/live-source.js";
import { readSnapshot } from "../console/model/cases.js";
import { isoDateTimeWords } from "../console/words/when.js";
import { read } from "../model/estate-read.js";
import { stateKeys } from "../model/manifest.js";
import { copyFor } from "../render/templates.js";
import * as build from "../rules/build.js";
import { type Estate, HOME_REGION, HUB, makeOfflineEstate, PLANT } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";
import { compositionOf } from "./composition.js";
import { caseIndexOf } from "./live-snapshot.js";
import { recordRiskRanking } from "./risk-ranking.js";
import { casesOf } from "./steps/common.js";

const KEY = stateKeys.liveSnapshot(LIVE_INSTANCE);
const ids = (html: string) =>
  [...html.matchAll(/class="story" id="[^"]+" data-key="p\/([^"]+)"/gu)].map((hit) => `f/${hit[1]}`);
const AI_UNAVAILABLE = "The installed scanner cannot reach the model endpoint in this release.";
const text = (html: string) => html.replace(/<[^>]*>/gu, " ").replace(/\s+/gu, " ");

function snapshot(estate: Estate) {
  const result = readSnapshot(estate.bucket.getJson(KEY));
  if (!result.ok) throw new Error(result.path);
  return result.value;
}

async function consoleOf(estate: Estate) {
  const ui = await consoleHarness([], { bucket: estate.bucket, instance: LIVE_INSTANCE, empty: true });
  ui.clock.now = new Date(estate.clock.now());
  ui.deps.live = liveSourceOf(ui.state);
  return ui;
}

function riskEstate(): Estate {
  const estate = makeOfflineEstate();
  estate.scenario.plants = true;
  estate.scenario.iamDenied = true;
  return estate;
}

describe("the scan-backed Risks ranking", () => {
  it("ranks current exposure and open GuardDuty backlog while keeping a pre-install outside creator on the board", async () => {
    const estate = makeOfflineEstate();
    estate.scenario.plants = true;
    estate.scenario.secondVendorRole = true;
    estate.scenario.trails = [];
    const at = new Date(estate.clock.now() - 3_600_000).toISOString();
    estate.scenario.guardDutySeenAt = at;
    estate.scenario.history = [
      {
        eventVersion: "1.09",
        eventID: "62be3582-65c9-4b52-beed-7c3828f2fa41",
        eventTime: at,
        eventName: "CreateRole",
        eventSource: "iam.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        recipientAccountId: HUB,
        userIdentity: {
          type: "IAMUser",
          accountId: PLANT.EXTERNAL_ACCOUNT,
          arn: `arn:aws:iam::${PLANT.EXTERNAL_ACCOUNT}:user/vendor`,
        },
        requestParameters: { roleName: "vendor-created-role" },
        responseElements: null,
      } as TrailEvent,
    ];
    const run = await liveRun(estate, 1);
    const rows = run.artifacts.findings;
    const history = rows.filter((f) => f.facts.before_install === true && f.facts.native_open !== true);
    expect(history.some((f) => f.rule_id === "V-003" && f.exposure.external_principal)).toBe(true);
    const ranked = snapshot(estate).posture.flatMap((p) => p.finding_ids);
    for (const f of history) expect(ranked).not.toContain(f.finding_id);
    expect(snapshot(estate).risk_ranking?.gaps.flat().join(" ")).toMatch(/Excluded .*from before Watch began/);
    const current = rows.filter((f) => ranked.includes(f.finding_id));
    expect(
      current.filter((f) => f.severity.assigned === "critical" && !f.facts.before_install).length,
    ).toBeGreaterThanOrEqual(4);
    expect(current.some((f) => f.rule_id === "V-014a" && f.exposure.internet)).toBe(true);
    expect(current.some((f) => f.rule_id === "V-019" && f.facts.before_install && f.facts.native_open)).toBe(true);
  }, 120_000);

  it("publishes ranks, evidence links and fixes with AI off, and keeps the order with reversed inputs and a denied grant", async () => {
    const off = riskEstate();
    const openModel = vi.fn(() => Promise.resolve(null));
    const first = await liveRun(off, 1, { deps: { agents: { converse: openModel } } });
    expect(openModel).not.toHaveBeenCalled();
    const ui = await consoleOf(off);
    const page = await ui.get(VIEWER, "/posture");
    expect(page.status).toBe(200);
    const order = ids(page.body);
    expect(order.length).toBeGreaterThan(1);
    const saved = await ui.state.getFindings(first.run_id);
    const top = saved?.findings.find((f) => f.finding_id === order[0]);
    expect(top?.severity.assigned).toBe("critical");
    const orderWords =
      "Risks ranks fixes by severity, internet exposure, access by an outside principal, active attack cases and age (oldest first).";
    for (const path of ["/posture", "/now/live?page=posture"]) {
      expect(text((await ui.get(VIEWER, path)).body)).toContain(orderWords);
    }
    for (const path of ["/", "/now/live?page=now"]) {
      const home = (await ui.get(VIEWER, path)).body;
      const topRisks = /<ol class="home-risks">.*?<\/ol>/su.exec(home)?.[0] ?? "";
      // A first scan with published ranks links to the same cards as Risks.
      const links = [...topRisks.matchAll(/href="\/posture#p-([^"]+)"/gu)].map(([, id]) => `f/${id}`);
      expect(links).toEqual(order.slice(0, 3));
      expect(text(home)).not.toContain(orderWords);
    }
    expect(text(page.body)).toMatch(/Severity High[^.]*internet exposure/);
    expect(text(page.body)).not.toContain("ranks here because");
    // Every card names the inputs that fired: its grade at least, never only that the finding is open.
    expect(text(page.body)).not.toMatch(/ is open, first seen/);
    expect(text(page.body)).toContain("First seen");
    expect(text(page.body)).toContain(AI_UNAVAILABLE);
    expect(text(page.body)).toContain("IAM users, roles and policies");
    expect(text(page.body)).toContain("Warden&#39;s role was refused");
    expect(page.body).not.toContain(PLANT.ACCESS_KEY_ID);
    expect(JSON.stringify(snapshot(off).posture)).not.toContain(PLANT.ACCESS_KEY_ID);
    if (top === undefined) throw new Error("top finding was not persisted");
    for (const id of order) {
      const row = saved?.findings.find((f) => f.finding_id === id);
      if (!row) throw new Error("missing ranked finding");
      const card = page.body.split(`data-key="p/${id.slice(2)}"`)[1]?.split("</article>")[0];
      expect(card).toContain(isoDateTimeWords(row.first_seen));
      expect(card).not.toContain(row.first_seen);
      expect(card).not.toContain([...row.evidence].map((e) => e.ref).sort()[0]);
    }
    expect(text(page.body)).toContain("Finding IDs break ties in ascending order");
    expect(text((await ui.get(VIEWER, "/now/live?page=posture")).body)).toContain(
      "Reach into protected resources was not measured",
    );
    expect(text(page.body)).toContain(copyFor(top).fix);
    const firstStory = snapshot(off).posture[0];
    expect(page.body).toContain(
      firstStory && firstStory.closes.findings > 1
        ? `href="/findings?story=${encodeURIComponent(firstStory.story_id)}"`
        : `href="/${top.finding_id}">Finding, evidence and full fix`,
    );
    const finding = await ui.get(VIEWER, `/${top.finding_id}`);
    expect(finding.status).toBe(200);
    expect(top.evidence.length).toBeGreaterThan(0);
    for (const cite of top.evidence.slice(0, 1)) expect(finding.body).toContain(cite.ref);
    const fragment = await ui.get(VIEWER, "/now/live?page=posture");
    expect(fragment.status).toBe(200);
    expect(ids(fragment.body)).toEqual(order);
    expect(fragment.body).not.toContain(PLANT.ACCESS_KEY_ID);

    const blocked = riskEstate();
    await liveRun(blocked, 1, {
      agents: true,
      deps: { agents: { converse: openModel, grant: () => Promise.resolve(read({ models: [], routed: [] })) } },
      around: (stages) => ({
        ...stages,
        persist_post: (ctx, a) => {
          a.findings.reverse();
          return stages.persist_post(ctx, a);
        },
      }),
    });
    expect(openModel).not.toHaveBeenCalled();
    const refused = await (await consoleOf(blocked)).get(VIEWER, "/posture");
    expect(ids(refused.body)).toEqual(order);
    expect(snapshot(blocked).posture).toEqual(snapshot(off).posture);
    expect(text(refused.body)).toContain(AI_UNAVAILABLE);
  }, 120_000);

  it("groups fixes and ranks critical exposure above older medium exposure", async () => {
    const estate = riskEstate();
    const { run_id, artifacts } = await liveRun(estate, 1);
    const saved = snapshot(estate);
    const ranked = new Set(saved.posture.flatMap((story) => story.finding_ids));
    const proved = artifacts.findings.find((f) => ranked.has(f.finding_id) && f.exposure.internet);
    const cases = casesOf(compositionOf(artifacts));
    const manifest = artifacts.manifest;
    if (!proved || !cases || !manifest) throw new Error("missing scan evidence");

    const publicAddress = {
      ...proved,
      rule_id: "V-051",
      title: "EC2 instance has a public address",
      severity: { ...proved.severity, floor: "medium", ceiling: "medium", assigned: "medium" } as const,
    };
    const findings = [
      { ...publicAddress, finding_id: "f/az11111111", first_seen: "2026-01-01T00:00:00Z" },
      { ...publicAddress, finding_id: "f/az11111112", first_seen: "2026-02-01T00:00:00Z", region: "us-west-1" },
      {
        ...proved,
        rule_id: "V-011",
        title: "Function policy admits callers outside your organization",
        first_seen: "2026-03-01T00:00:00Z",
        severity: { ...proved.severity, floor: "critical", ceiling: "critical", assigned: "critical" } as const,
      },
      { ...proved, finding_id: "f/az11111113", rule_id: "V-999" },
    ];
    const ranking = recordRiskRanking(
      { ...artifacts, findings, extra: new Map(artifacts.extra) },
      cases,
      caseIndexOf(run_id, manifest.started, cases),
      artifacts.evidence,
    );
    expect(ranking?.posture).toMatchObject([
      { severity: { word: "critical" }, finding_ids: [proved.finding_id] },
      { severity: { word: "medium" }, closes: { findings: 2 }, finding_ids: ["f/az11111111", "f/az11111112"] },
    ]);
    estate.bucket.putJson(KEY, { ...saved, ...ranking });
    const ui = await consoleOf(estate);
    const risks = await ui.get(VIEWER, "/posture");
    expect(ids(risks.body)).toEqual([proved.finding_id, "f/az11111111"]);
    expect(risks.body).toContain("See findings");
    expect(risks.body).toContain("Affected 2 resources");
    expect(text(risks.body)).toContain(
      "Excluded 1 open finding outside the ranked risk themes. It remains on Findings.",
    );
    expect(risks.body).toContain('<a href="/findings">Every open finding, ranked or not, is on Findings</a>');
    const home = (await ui.get(VIEWER, "/")).body.split('<ol class="home-risks">')[1]?.split("</ol>")[0];
    expect(home?.match(/href="\/posture#p-([^"]+)"/u)?.[1]).toBe(proved.finding_id.slice(2));

    const sameRemedy = Array.from({ length: 201 }, (_, i) => ({
      ...publicAddress,
      finding_id: `f/az${String(i).padStart(8, "0")}`,
    }));
    const split = recordRiskRanking(
      { ...artifacts, findings: sameRemedy, extra: new Map(artifacts.extra) },
      cases,
      caseIndexOf(run_id, manifest.started, cases),
      artifacts.evidence,
    );
    expect(split?.posture.map((card) => [card.closes.findings, card.finding_ids.length])).toEqual([
      [200, 200],
      [1, 1],
    ]);
    expect(split?.posture.flatMap((card) => card.finding_ids)).toEqual(sameRemedy.map((row) => row.finding_id));

    const base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const differentFixes = sameRemedy.slice(0, 23).map((f, i) => ({
      ...f,
      finding_id: `f/az111111${base58[i]}${base58[i]}`,
      title: `Check the public address of host ${i}`,
    }));
    const extra = recordRiskRanking(
      { ...artifacts, findings: differentFixes, extra: new Map(artifacts.extra) },
      cases,
      caseIndexOf(run_id, manifest.started, cases),
      artifacts.evidence,
    );
    expect(extra?.posture).toHaveLength(20);
    const rest = differentFixes.slice(20).map(({ finding_id }) => finding_id);
    expect(extra?.risk_ranking?.remaining).toEqual(rest);
    estate.bucket.putJson(KEY, { ...saved, ...extra });
    const remaining = await ui.get(VIEWER, "/posture/ranking");
    expect(remaining.status).toBe(200);
    expect(remaining.body).toContain('<ol start="21">');
    const links = [...remaining.body.matchAll(/<li><a href="\/(f\/[^"]+)"/g)].map((m) => m[1]);
    expect(links).toEqual(rest);
  }, 120_000);

  it("shows the ranking before an enabled agent runs and preserves exactly those cards after it runs", async () => {
    const estate = riskEstate();
    const ui = await consoleOf(estate);
    let before: ReturnType<typeof snapshot> | undefined;
    let pageBody = "";
    const run = await liveRun(estate, 1, {
      agents: true,
      around: (stages) => ({
        ...stages,
        agents: async (ctx, a) => {
          before = snapshot(estate);
          pageBody = (await ui.get(VIEWER, "/posture")).body;
          return stages.agents(ctx, a);
        },
      }),
    });
    const after = snapshot(estate);
    expect(ids(pageBody)).not.toHaveLength(0);
    expect(text(pageBody)).toContain(AI_UNAVAILABLE);
    expect(after.version).toBe(`${run.run_id}.agents`);
    expect(after.posture).toEqual(before?.posture);
    expect(after.risk_ranking).toEqual(before?.risk_ranking);
  }, 120_000);

  it("keeps protected facts off Home and Risks and skips findings without matching evidence bytes", async () => {
    const estate = riskEstate();
    const marker = `wd-withheld-secret-${"a".repeat(32)}-0`;
    const original = build.makeFinding;
    const factory = vi.spyOn(build, "makeFinding").mockImplementation((rule, clock, spec) =>
      original(rule, clock, {
        ...spec,
        facts: {
          ...spec.facts,
          a_admitted: marker,
          a_instruction: marker.replace("secret", "instruction"),
          a_observed: 17,
        },
      }),
    );
    const first = await liveRun(estate, 1).finally(() => factory.mockRestore());
    const ui = await consoleOf(estate);
    for (const path of ["/posture", "/now/live?page=posture"]) {
      const page = await ui.get(VIEWER, path);
      const cards = [...page.body.matchAll(/<article class="story".*?<\/article>/gsu)].map(([card]) => card);
      expect(cards.length).toBeGreaterThan(1);
      for (const card of cards) {
        expect(card).not.toMatch(/a_admitted|a_instruction|a_observed|‹17›/);
        expect(card).not.toContain(marker);
        expect(card).not.toContain(PLANT.ACCESS_KEY_ID);
      }
    }
    for (const path of ["/", "/now/live?page=now"]) {
      const { body } = await ui.get(VIEWER, path);
      expect(body).toContain('class="home-risks"');
      expect(body).not.toContain(marker);
      expect(body).not.toContain(PLANT.ACCESS_KEY_ID);
      expect(body).not.toContain('class="story"');
    }
    const saved = await ui.state.getFindings(first.run_id);
    const id = snapshot(estate).posture[0]?.finding_ids[0];
    expect(saved?.findings.some((f) => f.finding_id === id)).toBe(true);
    const artifacts = first.artifacts;
    const cases = casesOf(compositionOf(artifacts));
    const manifest = artifacts.manifest;
    if (!cases || !manifest) throw new Error("missing scan");
    const changed = artifacts.findings.map((f) =>
      f.finding_id === id ? { ...f, evidence: f.evidence.map((c) => ({ ...c, ahash_at_eval: "0".repeat(64) })) } : f,
    );
    const rank = recordRiskRanking(
      { ...artifacts, findings: changed, extra: new Map(artifacts.extra) },
      cases,
      caseIndexOf(first.run_id, manifest.started, cases),
      artifacts.evidence,
    );
    const order = rank?.posture.flatMap((p) => p.finding_ids) ?? [];
    expect(order.length).toBeGreaterThan(0);
    expect(order).not.toContain(id);
    expect(JSON.stringify(rank?.risk_ranking?.gaps)).toContain("without a complete set of matching evidence records");
  }, 120_000);

  it("distinguishes a completed scan with no ranked findings from an install awaiting its first full scan", async () => {
    const estate = makeOfflineEstate();
    const ui = await consoleOf(estate);
    const waiting = await ui.get(VIEWER, "/posture");
    expect(ids(waiting.body)).toEqual([]);
    expect(text(waiting.body)).not.toContain("No findings qualified for ranking");
    await liveRun(estate, 1, {
      around: (stages) => ({
        ...stages,
        normalise: async (ctx, a) => {
          const outcome = await stages.normalise(ctx, a);
          a.evidence = [];
          a.events = [];
          return outcome;
        },
      }),
    });
    ui.clock.now = new Date(estate.clock.now());
    const page = await ui.get(VIEWER, "/posture");
    expect(snapshot(estate).risk_ranking?.count).toBe(0);
    expect(ids(page.body)).toEqual([]);
    expect(text(page.body)).toContain("No findings qualified for ranking");
  }, 120_000);
});
