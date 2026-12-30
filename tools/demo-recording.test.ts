import { readFileSync } from "node:fs";
// biome-ignore lint/style/noRestrictedImports: test only. Runs the demo warrant script in a fresh realm like a browser.
import { runInNewContext } from "node:vm";
import { beforeAll, describe, expect, it } from "vitest";
import { DEMO_REGIONS, demoEstateBoard } from "../src/console/__fixtures__/big-board.js";
import { DEMO_CHAT_QUESTIONS } from "../src/console/__fixtures__/demo-chat.js";
import { DEMO_FEATURES, demoFootprint } from "../src/console/__fixtures__/demo-estate.js";
import {
  DEMO_ACCOUNTS,
  DEMO_CLUSTERS,
  DEMO_RELEASE,
  DEMO_SETUP_PARAMS,
  demoFootprintOf,
  demoInventory,
  demoLaneRead,
} from "../src/console/__fixtures__/demo-install.js";
import {
  attackSeverityBecause,
  demoCostBasis,
  demoCoverageProjection,
  demoCreationTimes,
  demoFeatureSplit,
  demoPaceIntervals,
  demoPaceOfEvidence,
  findingHistoryState,
} from "../src/console/__fixtures__/demo-reconcile.js";
import {
  CASE_OPEN_S,
  FIRST_CALL_S,
  LANE_S,
  PLAN_READY_S,
  STEP_EVERY_S,
  STEP_LEAD_S,
} from "../src/console/__fixtures__/scenarios.js";
import { everySection } from "../src/console/__fixtures__/settings-pages.js";
import { ALICE, HOST, NOW, stubToken } from "../src/console/__fixtures__/signing.js";
import { DEMO_BANNER_WORDS, decoratePage, visibleText } from "../src/console/demo/banner.js";
import { demoWarrantJs, resolveTargetRef } from "../src/console/demo/signer.js";
import { TOUR_STOPS } from "../src/console/demo/tour.js";
import { advisorFeatureTable, homeCosts, money } from "../src/console/pages/insights.js";
import { installCheckForm } from "../src/console/pages/install.js";
import { featureSection, featureTable } from "../src/console/pages/now-features.js";
import { handleConsoleRequest } from "../src/console/server.js";
import { parseInventory } from "../src/footprint/record.js";
import { parseReceipt } from "../src/lane/receipt.js";
import { Eid, RunId } from "../src/model/primitives.js";
import { INSTALLED_MODEL_CHOICE } from "../src/model/scanner-words.js";
import { OPEN_STATES } from "../src/run/digest.js";
import { localConsole, warrantWords } from "./console-local.js";
import { buildRecordingReconciliation } from "./demo-export-reconcile.js";
import { DEMO_CAPABILITIES, RECORDING_METHOD, recordingFacts } from "./demo-recording.js";
import { authorityTimes, chatFrameAt, dataReaderTimes, recordingEvents } from "./demo-step-times.js";
import { whereItLivesFile } from "./release/where-it-lives.js";

const offset = (s: number) => new Date(NOW.getTime() + s * 1000).toISOString();
const observedEvents = {
  firstCall: offset(FIRST_CALL_S),
  laneHandoff: offset(LANE_S),
  caseOpen: offset(CASE_OPEN_S),
  planReady: offset(PLAN_READY_S),
  signed: offset(30),
  firstStep: offset(30 + STEP_LEAD_S),
  secondStep: offset(30 + STEP_LEAD_S + STEP_EVERY_S),
};
const facts = recordingFacts({
  now: NOW,
  stepS: 1,
  maxS: 900,
  events: observedEvents,
});

// Each exported time field, by the record it is read from. A time field the export gains fails the reconciliation test
// until its source is named here.
const TIME_SOURCES: Readonly<Record<string, string>> = {
  "approver_and_practice.genesis_utc": "the stored time of the install's genesis authority record",
  "approver_and_practice.keepers[].confirmed_utc": "the stored time of each keeper's authority record",
  "approver_and_practice.posture_signed_on": "the date the demo posture says it was signed",
  "approver_and_practice.practice_runs[].at_utc": "each practice drill's start mark",
  "as_of_records[].as_of_utc": "the named record's own time",
  "chat_by_evidence_time.post_read_utc": "the chat frame shown at the post-read second of the recording",
  "chat_by_evidence_time.pre_read_utc": "the chat frame shown at the pre-read second of the recording",
  "data_reads.event_time_utc": "the read's own evidence time",
  "data_reads.hold_ledger_utc_early_sign": "the Defend ledger entry of the hold, early-sign run",
  "data_reads.timeline_entry_utc": "the case timeline entry that cites the read",
  "evidence_times.evidence[].utc": "each evidence item's time",
  "finding_history_sample[].first_seen": "the finding store's first-seen time",
  "finding_history_sample[].history[].started": "the start of each run in the finding's history",
  "signed_plans[].created_utc": "the signed warrant's created time",
  "signed_plans[].expires_at_utc": "the signed warrant's expiry",
  "suppressions[].expires": "the suppression ledger entry's expiry",
  "suppressions[].signed_at": "the suppression ledger entry's signature time",
};

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
const TIME_KEY = /^at$|_at$|(^|_)utc(_|$)|_on$/;
function timeFields(value: unknown, path = ""): string[] {
  if (Array.isArray(value)) return [...new Set(value.flatMap((v) => timeFields(v, `${path}[]`)))].sort();
  if (value === null || typeof value !== "object") return [];
  const out = Object.entries(value).flatMap(([key, v]) => {
    const at = path === "" ? key : `${path}.${key}`;
    const own = TIME_KEY.test(key) || (typeof v === "string" && ISO_TIME.test(v)) ? [at] : [];
    return [...own, ...timeFields(v, at)];
  });
  return [...new Set(out)].sort();
}

describe("the recording's facts", () => {
  it("say it is one deterministic replay on the fixture's clock, not a measurement of an install", () => {
    expect(facts).toMatchObject({ method: RECORDING_METHOD, samples: 1, deterministic: true, scenario: "attack" });
    expect(RECORDING_METHOD).toContain("not a measurement of an install");
    expect(facts.signature_wait).toBe("not_measured");
    expect(facts.clock_start_utc).toBe(NOW.toISOString());
  });

  it("give each stage at the fixture's own second and in UTC, in order", () => {
    expect(facts.stages.map((s) => [s.id, s.at_s])).toEqual([
      ["first_call", FIRST_CALL_S],
      ["lane_handoff", LANE_S],
      ["case_open", CASE_OPEN_S],
      ["plan_ready", PLAN_READY_S],
    ]);
    for (const s of facts.stages) expect(Date.parse(s.utc ?? "") - NOW.getTime()).toBe(Number(s.at_s) * 1000);
    const at = facts.stages.map((s) => Number(s.at_s));
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(facts.intervals_s).toEqual({
      first_call_to_lane_handoff: LANE_S - FIRST_CALL_S,
      first_call_to_case_open: CASE_OPEN_S - FIRST_CALL_S,
      first_call_to_plan_ready: PLAN_READY_S - FIRST_CALL_S,
      signature_to_first_step: STEP_LEAD_S,
      between_steps: STEP_EVERY_S,
    });
  });

  const intervalSources = {
    first_call_to_lane_handoff: ["firstCall", "laneHandoff"],
    first_call_to_case_open: ["firstCall", "caseOpen"],
    first_call_to_plan_ready: ["firstCall", "planReady"],
    signature_to_first_step: ["signed", "firstStep"],
    between_steps: ["firstStep", "secondStep"],
  } as const satisfies Record<keyof typeof facts.intervals_s, readonly (keyof typeof observedEvents)[]>;
  it.each(Object.entries(intervalSources))("reports no %s when either event is missing", (metric, sources) => {
    for (const source of sources) {
      const missing = recordingFacts({ now: NOW, stepS: 1, maxS: 900, events: { ...observedEvents, [source]: null } });
      expect(missing.intervals_s).toHaveProperty(metric, null);
      expect(missing.unobserved_events).toEqual([source]);
    }
  });

  it("reports no chat date before the first frame or when the phase has no response", () => {
    const track: Parameters<typeof chatFrameAt>[0] = { keys: [15, 30], frames: [{ "": { data: "body" } }, {}] };
    expect(chatFrameAt(track, 14)).toBeNull();
    expect(chatFrameAt(track, 30)).toBeNull();
    expect(chatFrameAt(track, 29)).toEqual({ at: 15, body: "body" });
  });

  it("reports no approval or practice timing for a missing authority record or drill", () => {
    const genesis = { seq: 1, lm: NOW.getTime(), kind: "genesis" };
    const confirmation = { seq: 2, lm: NOW.getTime() + 1000, kind: "keeper.confirm" };
    const drill = { case_id: "drill", marks: { t0: NOW.getTime() + 2000 } };
    expect(authorityTimes([confirmation], [drill]).genesisUtc).toBeNull();
    expect(authorityTimes([genesis], [drill])).toMatchObject({
      confirmedUtc: null,
      practiceAfterConfirmation: null,
    });
    expect(authorityTimes([genesis, confirmation], [])).toMatchObject({
      practice: [],
      practiceAfterConfirmation: null,
    });
    expect(authorityTimes([genesis, confirmation], [{ case_id: "drill" }])).toMatchObject({
      practice: [{ case_id: "drill", at_utc: null }],
      practiceAfterConfirmation: null,
    });
    expect(authorityTimes([genesis, confirmation], [drill]).practiceAfterConfirmation).toBe(true);
    // The ledger's genesis record is read by its own kind.
    expect(authorityTimes([genesis, confirmation], [drill]).genesisUtc).toBe(NOW.toISOString());
  });

  it.each([{ times: [] }, { times: [60] }])("reports no pace bounds with $times", ({ times }) => {
    expect(demoPaceIntervals(times)).toMatchObject({ min_s: null, max_s: null, intervals_s: [] });
  });

  it("label the model work it shows with what an installed scanner of this release has instead", () => {
    const site = JSON.parse(readFileSync("data/site/agents.json", "utf8")) as { installed_availability: string };
    expect(facts.capabilities).toEqual(DEMO_CAPABILITIES);
    expect(facts.capabilities.map((c) => c.id)).toEqual(["model_answers", "model_roles"]);
    for (const c of facts.capabilities) {
      if (c.id === "model_answers") {
        expect(c.installed).toBe("not_available");
        expect(c.says).toContain("without a model");
      } else {
        expect(c.installed).toBe("signed_choice");
        expect(c.says).toBe(site.installed_availability);
      }
    }
  });

  it("shows the recording notice and scanner limit before any script runs", () => {
    const page = decoratePage('<html lang="en"><head></head><body><main>Findings</main></body></html>', "/findings");
    expect(page).toMatch(/<details[^>]*data-demo-preview[^>]*><summary>[^<]+<\/summary>/);
    expect(visibleText(page)).toContain(DEMO_BANNER_WORDS.safety);
    expect(visibleText(page)).toContain(INSTALLED_MODEL_CHOICE);
  });
});

describe("reconciliation helpers", () => {
  it("computes pace intervals separating the opening burst from later creations and uses singular wording for equal bounds", () => {
    const pace = demoPaceIntervals([0, 8, 18, 28, 40, 50, 151, 183]);
    expect(pace.early_intervals_s).toEqual([8, 10, 10, 12, 10]);
    expect(pace.min_s).toBe(8);
    expect(pace.max_s).toBe(101);
    expect(pace.sentence).toContain("8 to 12 seconds in the opening burst");
    expect(demoPaceIntervals([0, 10, 20, 30, 40, 50, 60]).sentence).toBe(
      "Recorded creations land every 10 seconds in the opening burst, then every 10 seconds.",
    );
    expect(demoPaceIntervals([-53, -45, -35, -25, -13, -3, 65]).sentence).toBe(
      "Recorded creations land every 8 to 12 seconds in the opening burst, then every 68 seconds.",
    );
    expect(demoPaceIntervals([0, 10, 20]).sentence).toBe(
      "Recorded creations land every 10 seconds across the 2 observed intervals.",
    );
  });

  it("case screen pace equals evidence-derived reconciliation pace at t=15 and t>=289 including CreateRole and excluding GetCallerIdentity", async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
    });
    const textOf = (parts: readonly (string | { readonly estate: string })[]) =>
      parts.map((p) => (typeof p === "string" ? p : p.estate)).join("");

    t = 15;
    const snap15 = await c.scenario?.snapshot();
    const case15 = snap15?.cases[0];
    if (case15 === undefined) throw new Error("expected case at t=15");
    const pace15 = demoPaceOfEvidence(case15.evidence, NOW.getTime());
    expect(demoCreationTimes(case15.evidence, NOW.getTime())).toEqual([-53, -45, -35, -25, -13, -3]);
    expect(textOf(case15.swarm?.coordination[2] ?? [])).toBe(pace15.sentence);
    expect(pace15.sentence).toBe("Recorded creations land every 8 to 12 seconds across the 5 observed intervals.");

    t = 289;
    const snap289 = await c.scenario?.snapshot();
    const case289 = snap289?.cases[0];
    if (case289 === undefined) throw new Error("expected case at t=289");
    const pace289 = demoPaceOfEvidence(case289.evidence, NOW.getTime());
    expect(case289.evidence.some((e) => e.name === "CreateRole")).toBe(true);
    expect(demoCreationTimes(case289.evidence, NOW.getTime())).toContain(65);
    expect(demoCreationTimes(case289.evidence, NOW.getTime())).toContain(289);
    expect(textOf(case289.swarm?.coordination[2] ?? [])).toBe(pace289.sentence);
    expect(pace289.sentence).toBe(
      "Recorded creations land every 8 to 12 seconds in the opening burst, then every 28 to 68 seconds.",
    );
  });

  it("reconciles case severity wording with confirmed object reads", () => {
    const pre = attackSeverityBecause(false, false, false, "prod-customer-exports")
      .map((p) => (typeof p === "string" ? p : p.estate))
      .join("");
    const post = attackSeverityBecause(false, true, true, "prod-customer-exports")
      .map((p) => (typeof p === "string" ? p : p.estate))
      .join("");
    expect(pre).toContain("can reach customer data");
    expect(post).toContain("38 objects read from prod-customer-exports");
  });

  it("produces consistent finding state history across daily runs", () => {
    const day = 86_400_000;
    const latest = 10 * day;
    expect(findingHistoryState("NEW", 9 * day, 10 * day, latest)).toBeNull();
    expect(findingHistoryState("REOPENED", 9 * day, 1 * day, latest)).toBe("RESOLVED");
    expect(findingHistoryState("SUPPRESSED", 5 * day, 1 * day, latest, 8 * day)).toBe("PERSISTING");
    expect(findingHistoryState("SUPPRESSED", 9 * day, 1 * day, latest, 8 * day)).toBe("SUPPRESSED");
  });

  it("counts each observed cluster and unread feature in the installed table summary", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv);
    const snap = await c.scenario?.snapshot();
    if (!snap) throw new Error("expected scenario snapshot");
    const html = advisorFeatureTable(
      {
        ...snap,
        features: [
          {
            feature_id: "eks-audit-east",
            title: "East cluster audit logging",
            state: "off",
            adds: "",
            how: "",
            usd_month: null,
            price_basis: "",
          },
        ],
      },
      null,
      true,
    );
    expect(html).toMatch(/data-key="eks-audit-east"[^<]*<th[^>]*>[^<]+<\/th><td>Off<\/td>/);
    const unread = html.split("<td>Not checked</td>").length - 1;
    expect(unread).toBeGreaterThan(0);
    expect(html.match(/<td>Off<\/td>/g)).toHaveLength(1);
    expect(html).toContain("Not checked means the available records did not establish that setting.");
  });

  it("separates disabled and unchecked feature counts and keeps big-board trust_line equal to coverage summary", () => {
    const board = demoEstateBoard(120, 10).input;
    const split = demoFeatureSplit(DEMO_FEATURES, board);
    expect(split.off).toBeGreaterThan(0);
    expect(split.unknown).toBeGreaterThan(0);
    const suppressed = board.findings.filter((f) => f.state === "SUPPRESSED").length;
    const cov = demoCoverageProjection(board, DEMO_FEATURES, suppressed);
    expect(cov.active_suppressions).toBe(suppressed);
    expect(cov.optional_gaps.length).toBeGreaterThan(0);
    expect(cov.summary).toContain(`${suppressed} signed suppressions active`);
    expect(board.trust_line).toBe(cov.summary);
  });

  it("warrant signer and reconciliation share target reference, plan window UTC line, and warrant Created/Expires rows", async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
    });
    t = 15;
    const snap = await c.scenario?.snapshot();
    const planId = snap?.plans[0]?.plan_id;
    if (planId === undefined) throw new Error("expected a drafted plan at t=15");
    const planPage = String(
      (
        await c.serve({
          method: "GET",
          url: `/defend/plans/${planId}`,
          headers: { cookie: "wardensec_local_as=alice" },
          body: "",
        })
      ).body,
    );
    const frag = /\/__local\/warrant#([A-Za-z0-9_-]+)/.exec(planPage)?.[1];
    if (frag === undefined) throw new Error("expected a warrant hand-off link on the plan page");
    const words = warrantWords(frag);
    if (words === null) throw new Error("expected warrantWords to decode the plan");
    const exact = JSON.parse(words.exact) as {
      created: string;
      expires_at: string;
      steps: { n: number; act: string; target: Record<string, unknown> }[];
    };
    const readable = visibleText(planPage.match(/<pre data-signed>([\s\S]*?)<\/pre>/)?.[1] ?? "").trim();
    expect(words.lines.join(" ")).not.toMatch(/\bago by a\//);
    expect(readable).toBe(words.lines.join(" "));
    expect(words.rows).toContainEqual(["Created", exact.created]);
    expect(words.rows).toContainEqual(["Expires", exact.expires_at]);

    const keyStep = exact.steps.find((s) => s.act === "aws.iam.access_key.deactivate");
    if (keyStep === undefined) throw new Error("expected an access-key deactivation step");
    const resolved = resolveTargetRef(keyStep.target);
    expect(resolved.kind).toBe("iam.access_key");
    expect(resolved.ref).toBe(`${String(keyStep.target.arn)} (key ${String(keyStep.target.key_id)})`);

    interface FakeNode {
      tag: string;
      className: string;
      textContent: string;
      hidden: boolean;
      id: string;
      type: string;
      value: string;
      disabled: boolean;
      children: FakeNode[];
      appendChild(child: FakeNode): FakeNode;
      insertBefore(child: FakeNode, ref: FakeNode | null): FakeNode;
      setAttribute(name: string, val: string): void;
      addEventListener(): void;
      click(): void;
      scrollIntoView(): void;
    }
    const makeNode = (tag: string, id = ""): FakeNode => {
      const node: FakeNode = {
        tag,
        className: "",
        textContent: "",
        hidden: false,
        id,
        type: "",
        value: "",
        disabled: false,
        children: [],
        appendChild(child) {
          node.children.push(child);
          return child;
        },
        insertBefore(child, ref) {
          const idx = ref === null ? -1 : node.children.indexOf(ref);
          if (idx < 0) node.children.push(child);
          else node.children.splice(idx, 0, child);
          return child;
        },
        setAttribute: () => undefined,
        addEventListener: () => undefined,
        click: () => undefined,
        scrollIntoView: () => undefined,
      };
      return node;
    };
    const byId = new Map<string, FakeNode>(
      ["warrant", "warrant-title", "warrant-lede", "warrant-said", "warrant-exact", "warrant-body", "warrant-act"].map(
        (id) => [id, makeNode("div", id)],
      ),
    );
    const bodyNode = makeNode("body");
    const keyHex = "0123456789abcdef0123";
    const warrantPayload = { ...words, who: ALICE };
    runInNewContext(demoWarrantJs(), {
      window: { WD_DEMO: {}, addEventListener: () => undefined },
      document: {
        body: bodyNode,
        createElement: (tag: string) => makeNode(tag),
        createTextNode: (text: string) => ({ ...makeNode("#text"), textContent: text }),
        getElementById: (id: string) => byId.get(id) ?? null,
      },
      location: { hash: `#${keyHex}`, href: `https://demo.example.test/warrant/#${keyHex}`, reload: () => undefined },
      fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve(warrantPayload) }),
      sessionStorage: { getItem: () => null, setItem: () => undefined },
      setTimeout: () => 0,
      setInterval: () => 0,
      Date,
      JSON,
      Object,
      Array,
      String,
      Number,
      Math,
      RegExp,
      Promise,
    });
    await new Promise((r) => setTimeout(r, 0));
    const walk = (n: FakeNode): FakeNode[] => [n, ...n.children.flatMap(walk)];
    const saidNodes = walk(byId.get("warrant-said") as FakeNode);
    const windowLine = saidNodes.find((n) => n.className === "line times")?.textContent;
    expect(windowLine).toBe(`Signed plan window (UTC): drafted ${exact.created}, expires ${exact.expires_at}.`);
    const targetRefs = saidNodes.filter((n) => n.className === "note target-ref").map((n) => n.textContent);
    expect(targetRefs).toContain(`Target reference (${resolved.kind}): ${resolved.ref}`);
  });

  it("chat and Install Footprint show the total from one inventory, each from the same reading", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + 15_000,
      board: { total: 120, critical: 10 },
    });
    const inv = parseInventory(await c.harness.deps.footprint?.()) ?? demoInventory(NOW.getTime(), true);
    const snap = await c.scenario?.snapshot();
    if (snap === undefined) throw new Error("expected scenario snapshot");
    const hc = homeCosts({ inventory: inv.totals, footprint: demoFootprintOf(inv, snap.footprint), installed: false });
    expect(hc.fixed?.from).toBe("inventory");
    if (hc.total === null) throw new Error("expected total monthly cost");
    const totalStr = money(hc.total);

    const installHtml = String(
      (
        await c.serve({
          method: "GET",
          url: "/install/reference/footprint",
          headers: { cookie: "wardensec_local_as=alice" },
          body: "",
        })
      ).body,
    );
    const chatPage = String(
      (await c.serve({ method: "GET", url: "/chat", headers: { cookie: "wardensec_local_as=alice" }, body: "" })).body,
    );
    const token = /<form class="chat-form"[^>]*>\s*<input type="hidden" name="intent" value="([^"]+)"/.exec(
      chatPage,
    )?.[1];
    if (token === undefined) throw new Error("expected chat form intent token");
    const chatRes = await handleConsoleRequest(
      {
        method: "POST",
        url: "/chat",
        headers: {
          host: HOST,
          origin: `https://${HOST}`,
          "sec-fetch-site": "same-origin",
          "content-type": "application/x-www-form-urlencoded",
          [c.harness.deps.identity.header]: stubToken(ALICE),
        },
        body: new URLSearchParams({ intent: token, q: DEMO_CHAT_QUESTIONS.cost, as: "json" }).toString(),
      },
      { ...c.harness.deps },
    );
    const chatHtml = (JSON.parse(chatRes.body) as { html: string }).html;
    const installTotal = installHtml.match(/data-cost-lead><b>(\$[\d,]+\.\d\d) a month:/)?.[1];
    const chatTotal = chatHtml.match(/Warden costs about (\$[\d,]+\.\d\d) a month/)?.[1];
    expect(installTotal).toBe(totalStr);
    expect(chatTotal).toBe(totalStr);
    expect(chatHtml).not.toContain(": the m</p>");

    const basis = demoCostBasis(inv);
    expect(basis).toContain("2 zones");
    expect(basis).toContain("4 accounts");
    expect(basis).toContain("Includes Defend");
    expect(basis).toContain("Models:");
    expect(basis).not.toMatch(/one account|existing endpoints|reuses its network endpoints|agents off/i);
  });

  it("buildRecordingReconciliation matches rendered pace, signer target ref/kind, inventory cost rollup, and big-board coverage", async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
    });
    const { board, suppressions, ledger, scenario } = c;
    if (board === undefined || suppressions === undefined || ledger === undefined || scenario === undefined) {
      throw new Error("expected localConsole with board, suppressions, ledger, and scenario");
    }
    t = 15;
    const preReadSnap = await scenario.snapshot();
    const planId = preReadSnap.plans[0]?.plan_id;
    if (planId === undefined) throw new Error("expected drafted plan at t=15");
    const planPage = String(
      (
        await c.serve({
          method: "GET",
          url: `/defend/plans/${planId}`,
          headers: { cookie: "wardensec_local_as=alice" },
          body: "",
        })
      ).body,
    );
    const frag = /\/__local\/warrant#([A-Za-z0-9_-]+)/.exec(planPage)?.[1];
    const words = frag === undefined ? null : warrantWords(frag);
    if (words === null) throw new Error("expected warrantWords for plan");
    const warrantKey = "0123456789abcdef0123";
    const warrantJsonByKey = new Map([[warrantKey, JSON.stringify({ ...words, who: ALICE })]]);
    t = 289;
    const postReadSnap = await scenario.snapshot();

    t = 0;
    const signed = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
    });
    t = 15;
    const headers = { cookie: "wardensec_local_as=alice" };
    const page = await signed.serve({ method: "GET", url: `/defend/plans/${planId}`, headers, body: "" });
    const handoff = /\/__local\/warrant#([A-Za-z0-9_-]+)/.exec(String(page.body))?.[1];
    if (handoff === undefined) throw new Error("expected signable plan");
    const response = await signed.serve({
      method: "POST",
      url: "/__local/warrant",
      headers,
      body: new URLSearchParams({ handoff }).toString(),
    });
    expect(response.status).toBeLessThan(400);
    t = 289;
    const earlySignedSnap = await signed.scenario?.snapshot();
    if (!earlySignedSnap) throw new Error("expected signed scenario");
    const steps = recordingEvents(postReadSnap, preReadSnap, earlySignedSnap);
    expect(
      Object.fromEntries(
        Object.entries(steps).map(([event, at]) => [event, at === null ? null : new Date(at).toISOString()]),
      ),
    ).toEqual({
      ...observedEvents,
      signed: offset(15),
      firstStep: offset(15 + STEP_LEAD_S),
      secondStep: offset(15 + STEP_LEAD_S + STEP_EVERY_S),
    });
    const attack = postReadSnap.cases[0];
    if (attack === undefined) throw new Error("Missing attack case");
    expect(dataReaderTimes(attack, earlySignedSnap)).toMatchObject({
      early_sign_reader: "did_not_occur",
      hold_ledger_utc_early_sign: null,
      post_hold_reads_count: null,
    });
    expect(dataReaderTimes({ ...attack, evidence: [] }, earlySignedSnap)).toMatchObject({
      read_status: "did_not_occur",
      event_time_utc: null,
      timeline_entry_utc: null,
    });
    expect(dataReaderTimes({ ...attack, timeline: [] }, earlySignedSnap)).toMatchObject({
      read_status: "occurred",
      timeline_entry_utc: null,
    });
    const frameSnapshots = new Map([
      [15, preReadSnap],
      [289, postReadSnap],
    ]);
    const snapshotAt = (at: number) => {
      t = at;
      const snapshot = frameSnapshots.get(at);
      if (!snapshot) throw new Error(`Missing recording frame at ${at}`);
      return Promise.resolve(snapshot);
    };
    const rec = await buildRecordingReconciliation({
      root: process.cwd(),
      now: NOW,
      board,
      suppressions,
      ledger,
      harness: c.harness,
      scenario,
      mainKeys: [15, 289],
      preReadS: 15,
      postReadS: 289,
      preReadSnap,
      postReadSnap,
      earlySignedSnap,
      earlySignedTrackName: "",
      chatMain: { keys: [15, 289], frames: [{ "": { data: "pre" } }, { "": { data: "post" } }] },
      warrants: { [planId]: warrantKey },
      warrantJsonByKey,
      ledgerCounted: true,
      snapshotAt,
    });

    expect(rec.suppressions).toHaveLength(suppressions.length);
    expect(rec.suppressions.length).toBeGreaterThan(0);
    for (const row of rec.suppressions) {
      const signed = suppressions.find((record) => record.finding_id === row.finding_id);
      expect(row).toMatchObject({
        state: "SUPPRESSED",
        ledger_seq: signed?.seq,
        ledger_sha256: signed?.sha256,
        signed_at: signed?.signed_at,
        expires: signed?.expires,
        owner: signed?.owner,
      });
      expect(board.findings.find((finding) => finding.fid === row.finding_id)?.state).toBe("SUPPRESSED");
    }

    const open = board.findings.filter((row) => OPEN_STATES.has(row.state)).map((row) => row.fid);
    const groups = postReadSnap.posture.slice(0, 5);
    const grouped = new Set(groups.flatMap((group) => group.finding_ids));
    const outside = open.filter((id) => !grouped.has(id));
    expect(rec.posture_grouping).toEqual({
      total_open: open.length,
      grouped_open: open.length - outside.length,
      ungrouped_open: outside.length,
      stories: groups.map((group) => ({ story_id: group.story_id, rank: group.rank, finding_ids: group.finding_ids })),
      ungrouped_finding_ids: outside,
    });
    const read = attack.evidence.find((e) => e.id === "ev/data-read");
    expect(read).toBeDefined();
    expect(rec.data_reads).toMatchObject({
      count: 38,
      outcome: "succeeded",
      event_time_utc: read?.at,
      early_sign_reader: "did_not_occur",
      hold_ledger_utc_early_sign: null,
    });
    expect(rec.data_reads.severity_because_post_read).toContain("38 objects read");
    expect(rec.data_reads.severity_because_pre_read).not.toContain("38 objects read");

    const agents = JSON.parse(readFileSync("data/site/agents.json", "utf8")).offline.costs.agents;
    expect(rec.agent_ceilings).toEqual({
      day_usd: agents.day_usd,
      attack_reserve_usd: agents.attack_reserve_usd,
      chat_day_usd: agents.chat_day_usd,
      hard_ceiling: agents.hard_ceiling,
      attack_ceiling_day_usd: agents.day_usd + agents.attack_reserve_usd,
      source: "data/site/agents.json",
    });

    expect(rec.evidence_join.case_id).toBe(attack.case_id);
    expect(rec.evidence_join.case_evidence_ids).toEqual(attack.evidence.map((item) => item.id));
    expect(rec.evidence_join.linked_findings.map((row) => row.finding_id)).toEqual(attack.findings);
    for (const linked of rec.evidence_join.linked_findings) {
      expect(linked.evidence_refs).toEqual(board.findings.find((row) => row.fid === linked.finding_id)?.evidence);
      expect(linked.case_evidence_ids.length).toBeGreaterThan(0);
      for (const id of linked.case_evidence_ids) {
        const item = attack.evidence.find((e) => e.id === id);
        expect(item?.fields).toContainEqual({ field: "finding", value: { estate: linked.finding_id } });
      }
    }

    const proposals = postReadSnap.harden ?? [];
    expect(rec.harden_proposals.map((row) => row.proposal_id)).toEqual(proposals.map((row) => row.id));
    const signable = proposals.filter((row) => row.kind === "suppression" || row.kind === "rule.tighten");
    const manual = proposals.filter((row) => !signable.includes(row));
    expect(rec.harden_split).toMatchObject({
      total: proposals.length,
      signable_count: signable.length,
      manual_count: manual.length,
      signable_ids: signable.map((row) => row.id),
      manual_ids: manual.map((row) => row.id),
    });
    expect(manual.length).toBeGreaterThan(0);
    for (const joined of rec.harden_proposals) {
      const proposal = proposals.find((row) => row.id === joined.proposal_id);
      expect(joined.finding_ids).toEqual(proposal?.findings);
      expect(joined.evidence_refs).toEqual([
        ...new Set(joined.finding_ids.flatMap((id) => board.findings.find((row) => row.fid === id)?.evidence ?? [])),
      ]);
    }

    expect(rec.finding_evidence_sample.length).toBeGreaterThan(0);
    for (const row of rec.finding_evidence_sample) {
      expect(row.evidence_refs).toEqual(board.findings.find((finding) => finding.fid === row.finding_id)?.evidence);
      expect(row.stored_evidence_ids).toEqual(
        await Promise.all(
          row.evidence_refs.map(
            async (id) => (await c.harness.state.getEvidence(RunId.parse(board.run.run_id), Eid.parse(id)))?.eid,
          ),
        ),
      );
    }
    expect(rec.chat_by_evidence_time).toEqual({
      kind: "data",
      pre_read_s: 15,
      pre_read_utc: offset(15),
      pre_read_body_id: "pre",
      post_read_s: 289,
      post_read_utc: offset(289),
      post_read_body_id: "post",
      distinct_bodies: true,
    });
    expect(rec.finding_history_sample.map((row) => row.current_state)).toEqual([
      "NEW",
      "REOPENED",
      "SUPPRESSED",
      "PERSISTING",
      "RESOLVED",
    ]);
    for (const row of rec.finding_history_sample) {
      expect(row.first_seen).toBe(board.findings.find((finding) => finding.fid === row.finding_id)?.first_seen);
      const entries = await Promise.all(
        board.history.runs.map(async ({ run_id, started }) => {
          const historical = await c.harness.state.getDashboardRunInput(RunId.parse(run_id));
          const old = historical?.findings.find((finding) => finding.fid === row.finding_id);
          return old ? { run_id, started, state: old.state } : null;
        }),
      );
      expect(row.history).toEqual(entries.filter((entry) => entry !== null));
    }
    expect(rec.evidence_times.max_claim_before_evidence_s).toBe(0);
    expect(rec.evidence_times.evidence).toEqual(
      attack.evidence.map((e) => ({
        id: e.id,
        at_s: (Date.parse(e.at) - NOW.getTime()) / 1000,
        utc: e.at,
        source: e.source,
        name: e.name,
      })),
    );

    const inventory = parseInventory(await c.harness.deps.footprint?.());
    if (!inventory) throw new Error("Expected the demo inventory");
    expect(rec.inventory).toEqual({
      accounts: DEMO_ACCOUNTS.map(({ id, alias }) => ({ id, alias })),
      clusters: DEMO_CLUSTERS.map(({ account, region, name }) => ({ account, region, name })),
      regions: DEMO_SETUP_PARAMS.find((row) => row.name === "ProxiedRegions")?.shown?.split(","),
      resource_count: inventory.rows.length,
    });
    const quote = whereItLivesFile().cost.example;
    const costs = homeCosts({ inventory: inventory.totals, footprint: postReadSnap.footprint });
    expect(rec.cost_rollup).toMatchObject({
      fixed_usd_month: inventory.totals.usd_month_fixed,
      model_month_estimate_usd: costs.month?.usd,
      total_usd_month: costs.total,
      install_reference: {
        basis: quote.basis,
        eks_watch_usd: quote.eks.watch,
        eks_defend_usd: quote.eks.with_defend,
        ecs_watch_usd: quote.ecs.watch,
        ecs_defend_usd: quote.ecs.with_defend,
      },
    });
    expect(rec.feature_counts).toEqual(demoFeatureSplit(postReadSnap.features, board));
    expect(rec.feature_counts.items).toHaveLength(
      rec.feature_counts.on + rec.feature_counts.partial + rec.feature_counts.off + rec.feature_counts.unknown,
    );
    expect(rec.case_ledger_shared.ledger_counted).toBe(true);
    expect(rec.case_ledger_shared.authority_seqs).toEqual(ledger.hub.map((_, index) => index));
    expect(rec.approver_and_practice.all_practice_after_confirmation).toBe(true);
    const confirmed = rec.approver_and_practice.keepers[1]?.confirmed_utc;
    expect(confirmed).toEqual(expect.any(String));
    expect(rec.approver_and_practice.practice_runs.length).toBeGreaterThan(0);
    for (const drill of rec.approver_and_practice.practice_runs) {
      expect(Date.parse(drill.at_utc ?? "")).toBeGreaterThan(Date.parse(confirmed ?? ""));
    }
    expect(rec.as_of_records).toEqual(
      expect.arrayContaining([
        { label: "latest_full_scan", as_of_utc: board.run.finished, record_id: board.run.run_id, record_kind: "run" },
        { label: "attack_case_opened", as_of_utc: attack.opened_at, record_id: attack.case_id, record_kind: "case" },
        { label: "customer_data_read", as_of_utc: read?.at, record_id: read?.id, record_kind: "evidence" },
        {
          label: "install_inventory",
          as_of_utc: inventory.at,
          record_id: inventory.install_id,
          record_kind: "inventory",
        },
      ]),
    );
    expect(rec.as_of_records).toHaveLength(9);
    expect(recordingFacts({ now: NOW, stepS: 1, maxS: 900, events: steps, reconciliation: rec })).toMatchObject({
      reconciliation: rec,
      unobserved_events: [],
      signature_wait: "not_measured",
    });

    const signedPlan = preReadSnap.plans.find((p) => p.plan_id === planId);
    const draft = postReadSnap.plans.find((p) => p.plan_id === postReadSnap.cases[0]?.response.contain_plan_id);
    expect(draft?.plan_id).not.toBe(planId);
    expect(rec.case_ledger_shared).toMatchObject({ plan_id: planId, plan_sha256: signedPlan?.plan_sha256 });
    expect(rec.case_ledger_shared.defend_head_seq_signed).toBeGreaterThan(41);
    expect(rec.case_and_plan).toMatchObject({
      plan_id: draft?.plan_id,
      plan_sha256: draft?.plan_sha256,
      plan_state: "drafted",
    });
    expect(rec.case_and_plan).not.toHaveProperty("defend_head_seq_signed");
    for (const [at, pace] of [
      [15, rec.pace.at_entry],
      [289, rec.pace],
    ] as const) {
      t = at;
      const page = await c.serve({
        method: "GET",
        url: `/c/${rec.case_and_plan.case_id}`,
        headers: { cookie: "wardensec_local_as=alice" },
        body: "",
      });
      expect(page.status).toBe(200);
      expect(String(page.body)).toContain(pace.sentence);
    }
    expect(rec.pace.sentence).toBe(
      "Recorded creations land every 8 to 12 seconds in the opening burst, then every 28 to 68 seconds.",
    );

    const exactPlan = JSON.parse(words.exact) as { created: string; expires_at: string; steps: { n: number }[] };
    expect(rec.signed_plans).toHaveLength(1);
    expect(rec.signed_plans[0]).toMatchObject({
      plan_id: planId,
      warrant_key: warrantKey,
      created_utc: exactPlan.created,
      expires_at_utc: exactPlan.expires_at,
    });
    expect(rec.signed_plans[0]?.steps.map((step) => step.n)).toEqual(exactPlan.steps.map((step) => step.n));
    const keyStep = rec.signed_plans[0]?.steps.find((s) => s.act === "aws.iam.access_key.deactivate");
    const exactKeyStep = (
      JSON.parse(words.exact) as { steps: { act: string; target: Record<string, unknown> }[] }
    ).steps.find((s) => s.act === "aws.iam.access_key.deactivate");
    expect(keyStep?.target_kind).toBe("iam.access_key");
    expect(keyStep?.target_ref).toBe(resolveTargetRef(exactKeyStep?.target).ref);

    expect(rec.coverage).toEqual(demoCoverageProjection(board, postReadSnap.features, suppressions.length));
    expect(rec.coverage.summary).toBe(board.trust_line);
    expect(rec.cost_rollup.basis).toContain("2 zones");
    expect(rec.cost_rollup.basis).toContain("4 accounts");
    expect(rec.cost_rollup.basis).toContain("Includes Defend");
    expect(rec.cost_rollup.basis).not.toMatch(
      /one account|existing endpoints|reuses its network endpoints|agents off/i,
    );
    expect(rec.cost_rollup.install_reference.basis).toContain("one account");

    // Passing inventory totals through homeCosts takes inventory.usd_month_fixed even when raw lines differ.
    const baseInv = parseInventory(await c.harness.deps.footprint?.()) ?? demoInventory(NOW.getTime(), true);
    const shiftedFixed = Math.round((baseInv.totals.usd_month_fixed + 0.01) * 100) / 100;
    const origFootprint = c.harness.deps.footprint;
    const proposal = proposals[0];
    if (!proposal) throw new Error("Expected a hardening proposal");
    const offered = { ...proposal, id: "demo-signable", kind: "rule.tighten" as const };
    c.harness.deps.footprint = () =>
      Promise.resolve({ ...baseInv, totals: { ...baseInv.totals, usd_month_fixed: shiftedFixed } });
    try {
      const shiftedRec = await buildRecordingReconciliation({
        root: process.cwd(),
        now: NOW,
        board,
        suppressions,
        ledger,
        harness: c.harness,
        scenario,
        mainKeys: [15, 289],
        preReadS: 15,
        postReadS: 289,
        preReadSnap,
        postReadSnap: { ...postReadSnap, footprint: demoFootprint(2.1), harden: [...proposals, offered] },
        earlySignedSnap: null,
        earlySignedTrackName: "",
        chatMain: { keys: [15, 289], frames: [{ "": { data: "pre" } }, { "": { data: "post" } }] },
        warrants: { [planId]: warrantKey },
        warrantJsonByKey,
        ledgerCounted: true,
        snapshotAt,
      });
      expect(shiftedRec.case_ledger_shared.defend_head_seq_signed).toBeNull();
      expect(shiftedRec.harden_split.signable_ids).toContain(offered.id);
      expect(shiftedRec.harden_split.manual_ids).not.toContain(offered.id);
      expect(shiftedRec.cost_rollup.fixed_usd_month).toBe(shiftedFixed);
      // Every time the export carries is named for the record it is read from (TIME_SOURCES); none claims a receipt.
      expect(timeFields(rec)).toEqual(Object.keys(TIME_SOURCES).sort());
    } finally {
      c.harness.deps.footprint = origFootprint;
    }
  }, 60_000);
});

describe("recorded console at the first signing opportunity", () => {
  const pages: Record<string, string> = {};
  beforeAll(async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
      cacheAuthorityAtSameTime: true,
    });
    t = PLAN_READY_S;
    const snap = await c.scenario?.snapshot();
    t += 0.5;
    expect((await c.scenario?.snapshot())?.version.split(".")[0]).toBe(snap?.version.split(".")[0]);
    t = PLAN_READY_S;
    if (!snap?.cases[0] || !snap.plans[0]) throw new Error("missing recording");
    const get = async (url: string) =>
      c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
    const urls = [
      "/",
      "/agents",
      "/harden",
      "/needs",
      "/install",
      "/runs",
      "/findings",
      "/vulnerabilities",
      `/c/${snap.cases[0].case_id}`,
      `/defend/plans/${snap.plans[0].plan_id}`,
    ];
    for (const url of urls) {
      const page = await get(url);
      expect(page.status, url).toBe(200);
      pages[url.split("/")[1] || "home"] = decoratePage(page.body.toString(), url);
    }
    // Settings opens as an index now, so its section pages are read as one.
    const section = async (_who: string, path: string) => ({ status: 200, body: String((await get(path)).body) });
    pages.settings = decoratePage((await everySection({ get: section }, "alice")).body, "/settings");
    pages.health = String((await get("/install/reference/health")).body);
    pages.probe = (
      await c.harness.post(ALICE, "/install/check/bedrock_access", {}, installCheckForm("bedrock_access"))
    ).body;
    pages.footprint = String((await get("/install/reference/footprint")).body);
    for (t of [-85, -57, -52]) {
      expect((await c.scenario?.snapshot())?.cases, `prelude ${t}`).toHaveLength(0);
      pages[`prelude${t}`] = String((await get("/agents")).body);
    }
    t = PLAN_READY_S - 12;
    const early = await c.scenario?.snapshot();
    if (!early?.cases[0] || early.plans.length) throw new Error("expected an open case before its plan");
    pages.earlyAgents = String((await get("/agents")).body);
    pages.earlyCase = String((await get(`/c/${early.cases[0].case_id}`)).body);
    t = PLAN_READY_S + 600;
    pages.late = String((await get("/agents")).body);
    for (const path of ["/rules/V-999", "/ledger/999", `/c/${"e".repeat(64)}`, "/vulnerabilities/a/CVE-0000-0000"]) {
      const page = await get(path);
      pages[path] = page.body.toString();
      pages[`${path}-status`] = String(page.status);
    }
  }, 60000);
  const page = (key: string) => pages[key] ?? "";
  it("qualifies each demo attribution inside its element", () => {
    expect(page("harden")).toContain("Checked: code confirmed the cited facts");
    const hits = [page("harden"), page("agents"), page("late"), page("c"), ...TOUR_STOPS.map((s) => s.text)].flatMap(
      (html) =>
        html
          .split(/<[^>]+>/)
          .filter((t) =>
            /AI agents: on|second[- ]model|Written by the agent|handed it to the lead agent|second opinion checked|A model from a different maker/i.test(
              t,
            ),
          ),
    );
    expect(hits.length).toBeGreaterThanOrEqual(7);
    for (const hit of hits) expect(hit).toContain("not in this release");
  });
  it("qualifies Settings, model totals, and each model feed or handled item where it appears", () => {
    const settings = page("settings").split('id="s-agents"')[1] ?? "";
    expect(settings.match(/<table class="models">[\s\S]*?<\/table>/)?.[0]).toContain("not in this release");
    expect(settings.match(/<dt>Second opinion<\/dt><dd>[\s\S]*?<\/dd>/)?.[0]).toContain("not in this release");
    expect(settings.match(/<h3>AI agents: on[^<]+<\/h3>/)?.[0]).toContain("not in this release");
    expect(settings.match(/<p class="setting-value">[^<]+<\/p>/)?.[0]).toContain("not in this release");
    for (const key of ["agents", "late", "c", "earlyAgents", "earlyCase", "prelude-85", "prelude-57", "prelude-52"]) {
      const html = page(key);
      const feed = [...html.matchAll(/<ol class="feed"[^>]*>([\s\S]*?)<\/ol>/g)]
        .flatMap((m) => m[1]?.match(/<li\b[^>]*>[\s\S]*?<\/li>/g) ?? [])
        .filter((row) => !/job-(code|defend)\b/.test(row));
      expect(feed.length, key).toBeGreaterThan(0);
      for (const row of feed) expect(row, key).toContain("not in this release");
      if (key === "earlyCase") continue;
      if (key === "c") {
        expect(html.match(/<dt>Models<\/dt><dd>[\s\S]*?<\/dd>/)?.[0]).toContain("not in this release");
      } else {
        const handled = html.match(/<li class="item handled [^>]*>[\s\S]*?<\/li>/g) ?? [];
        expect(handled.length).toBeGreaterThan(0);
        for (const row of handled) expect(row).toContain("not in this release");
        expect(html.match(/<p>[\d,]+ model calls?[^<]*<\/p>/)?.[0]).toContain("not in this release");
      }
    }
  });
  it("qualifies each reported model state, daily spend and one-token check in Install and Health", () => {
    for (const key of ["install", "health"]) {
      const rows = page(key).match(/<li>Model(?:[: ]| spend)[\s\S]*?<\/li>/g) ?? [];
      expect(
        rows.some((row) => row.includes("Model: On")),
        key,
      ).toBe(true);
      expect(
        rows.some((row) => row.includes("Model spend")),
        key,
      ).toBe(true);
      for (const row of rows) expect(row, key).toContain("not in this release");
    }
    const probe = (page("probe").match(/<li>[\s\S]*?<\/li>/g) ?? []).filter((row) => row.includes("one-token probe"));
    expect(probe.length).toBeGreaterThan(0);
    for (const row of probe) expect(row).toContain("not in this release");
  });
  it("uses the same confirmed Pager reading on Home and Install, without an urgent test reminder", () => {
    for (const key of ["install", "health", "settings"]) {
      const text = visibleText(page(key));
      for (const topic of ["Pager", "Notice"]) expect(text, key).toContain(`${topic} has 1 confirmed and 0 pending.`);
    }
    // Home names the alarm address only when no alarm reaches anyone. With a confirmed one Warden is working.
    expect(page("home")).toContain('data-warden-state="working"');
    expect(page("home")).not.toContain('data-key="pager"');
    expect(page("home")).not.toMatch(/class="pill health health-(?:failing|unknown)"/);
    expect(page("install")).not.toContain("Pager test needed");
    expect(page("install")).not.toMatch(/<li class="need need-look" data-check="alarms.pager"/);
  });
  it("qualifies model activity, job outcomes and AI costs within their own elements", () => {
    for (const key of ["agents", "earlyAgents", "late", "prelude-85", "prelude-57", "prelude-52"]) {
      const html = page(key);
      for (const heading of [
        "What the models did today",
        "What the agent is doing",
        "Spend against each ceiling",
        "Roles and models",
        "Answers dropped",
      ]) {
        const block = (html.match(/<h[23][^>]*>[\s\S]*?<\/h[23]>/g) ?? []).find((s) => s.includes(heading));
        expect(block, heading).toContain("not in this release");
      }
      for (const table of ["models", "agent-roles", "agent-ceilings", "agent-drops"]) {
        const body = html.split(`<table class="${table}">`)[1]?.split("</table>")[0] ?? "";
        const rows = body.split("<tbody>")[1]?.match(/<tr>.*?<\/tr>/g) ?? [];
        expect(rows.length, table).toBeGreaterThan(0);
        for (const row of rows) expect(row, table).toContain("not in this release");
      }
      const jobs = html.match(/<li class="agent-run"[^>]*>[\s\S]*?<\/li>/g) ?? [];
      expect(jobs.length).toBeGreaterThan(0);
      for (const job of jobs) expect(job).toContain("not in this release");
      expect(html.match(/<span class="cap">Spend today[^<]*<\/span>/)?.[0]).toContain("not in this release");
    }
    const costs = page("footprint").match(/<p class="muted">[^<]*(?:a month for AI|AI today:)[^<]*<\/p>/g) ?? [];
    expect(costs).toHaveLength(2);
    for (const line of costs) expect(line).toContain("not in this release");
  });

  it("keeps recording explanations off installed change-check reads and offers a retry", async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + t * 1000,
      board: { total: 120, critical: 10 },
      cacheAuthorityAtSameTime: true,
    });
    t = PLAN_READY_S + 600;
    const sc = c.scenario;
    if (!sc) throw new Error("expected a recording");
    const snapshot = sc.snapshot.bind(sc);
    sc.snapshot = async () => ({ ...(await snapshot()), label: null });
    Object.defineProperty(sc, "recording", { get: () => false, configurable: true });
    const get = async (url: string) =>
      String((await c.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" })).body);
    // Settings opens as an index now; the agents stand on their section page.
    for (const path of [
      "/settings?tab=agents",
      "/install/reference/footprint",
      "/install",
      "/install/reference/health",
    ]) {
      const html = await get(path);
      expect(html, path).toContain("<main");
      const elements =
        path === "/settings?tab=agents"
          ? html.split('id="s-agents"')[1]?.split("</section>")[0]
          : html.split("<main")[1]?.split("</main>")[0];
      expect(elements, path).not.toContain("preview, not in this release");
      if (path === "/settings?tab=agents") expect(html).toContain('id="s-agents"');
      if (path.endsWith("footprint")) expect(html).toMatch(/a month for AI|AI today:/);
      if (path === "/install") expect(html).toContain("Model: On");
    }
    for (const path of ["/findings", "/runs"]) {
      const html = await get(path);
      expect(html).not.toContain("this recording keeps only their summaries");
      expect(html).toContain("These counts cover the records shown.");
      expect(html).toContain(path === "/runs" ? "Reload Runs to retry" : "Check Runs");
    }
    c.harness.deps.store.earlierChangeBoards = () =>
      Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
    for (const path of ["/findings", "/runs"]) {
      const html = await get(path);
      expect(html).not.toContain("the history lists checks without matching finding records");
      expect(html).toContain("Earlier change-check records could not be read");
      expect(html).toContain("denied");
    }
  });
  it("names the recording release, scope and no-send guarantee in the banner", () => {
    const banner = page("home").match(/<div class="demo-banner".*?<\/div>/)?.[0] ?? "";
    expect(banner).toContain("Nothing you do leaves this page");
    expect(banner).toContain("EKS");
    expect(banner).toContain("/docs/supported-scope#limits-on-ecsfargate");
    expect(DEMO_RELEASE.version).toBe("0.1.1");
    expect(banner).toContain(`v${DEMO_RELEASE.version}`);
    expect(visibleText(page("install"))).toContain(`Version Running ${DEMO_RELEASE.version}`);
  });
  it("expands actors and UTC times in the recorded plan without changing its step titles", () => {
    for (const key of ["c", "defend"]) {
      const html = page(key);
      const lines = visibleText(html.match(/<pre data-signed>([\s\S]*?)<\/pre>/)?.[1] ?? "");
      expect(lines).toMatch(/Created .* UTC by/);
      expect(lines).not.toMatch(/ago|a\/[a-z0-9-]+|blocked addresses/);
      for (const [, verb] of html.matchAll(/class="step-verb" data-signed>([^<]+)/g))
        expect(lines).toContain(`. ${verb}:`);
    }
  });
  it("matches the case decision to its recorded evidence", () => {
    const decision = page("c").match(/<section [^>]*id="decide"[\s\S]*?<\/section>/)?.[0] ?? "";
    expect(decision).toContain('<button type="submit">');
    expect(decision).not.toMatch(/case_refreshing|cannot match this case/);
  });
  it("shows the same first signing action and count on Home and Needs", () => {
    // Home keeps the steps of an attack in the attack's own card, so both pages share the number in the menu.
    const count = (s: string) => Number(/data-needs-you="(\d+)"/.exec(s)?.[1]);
    expect(count(page("home"))).toBeGreaterThanOrEqual(2);
    expect(count(page("needs"))).toBe(count(page("home")));
    expect(Number(/data-count="needs_you">(\d+)/.exec(page("needs"))?.[1])).toBe(count(page("home")));
    const signs = /<a class="button sign" data-primary data-approver href="([^"]+)"/.exec(page("home"))?.[1];
    expect(signs).toMatch(/\/defend\/plans\/.+\/sign/);
    expect(/<li class="item need[^>]*>[\s\S]*?href="([^"]+)"/.exec(page("needs"))?.[1]).toBe(signs);
  });
  it("reports the same number of waves in text and tree", () => {
    const waves = visibleText(page("c")).match(/over \d+ waves/g) ?? [];
    expect(waves.length).toBeGreaterThanOrEqual(2);
    expect(new Set(waves).size).toBe(1);
  });
  it("times the trail gap to the second", () => {
    expect(visibleText(page("c"))).toMatch(/09:59:03 UTC to 09:59:53 UTC \(50 s\)/);
  });
  it("explains incomplete change-check records and how to retry", () => {
    const text = visibleText(page("findings"));
    expect(text).toContain("These counts cover the records shown.");
    expect(text).toContain("Earlier change-check records are missing");
    expect(page("findings")).toContain('href="/runs#hourly">Check Runs</a>');
    for (const key of ["findings", "runs"]) {
      expect(visibleText(page(key))).toContain("this recording keeps only their summaries");
    }
    expect(page("runs")).toContain('id="hourly"');
  });
  it("uses the same cluster and Region inventory in Settings and vulnerabilities", () => {
    expect(page("vulnerabilities")).not.toContain("prod-main");
    // Home speaks of Regions only when Warden did not check one of them.
    expect(page("home")).not.toContain('data-sect="not-checked"');
    expect(visibleText(page("settings"))).toContain(`${DEMO_REGIONS.length} of ${DEMO_REGIONS.length} Regions covered`);
    for (const c of DEMO_CLUSTERS) expect(page("settings")).toContain(c.name);
    for (const r of DEMO_REGIONS) expect(page("settings")).toContain(r);
    expect(page("settings")).not.toMatch(/data-region-state="(?:deployed_quiet|not_deployed|unread)"/);
  });
  it("identifies each absent object in both title and heading", () => {
    for (const path of Object.keys(pages).filter((p) => p.startsWith("/") && !p.endsWith("-status"))) {
      expect(page(`${path}-status`), path).toBe("404");
      for (const tag of ["title", "h1"])
        expect(page(path).split(`<${tag}>`)[1]?.split("<")[0], path).toContain(`${path.split("/").at(-1)} not found`);
    }
  });
});

it("matches the feature lists, hand-offs and the records behind each activity", async () => {
  let t = 0;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    board: { total: 120, critical: 10 },
  });
  t = PLAN_READY_S;
  const snap = await c.scenario?.snapshot();
  if (!snap?.cases[0]) throw new Error("missing recording");
  const keys = (html: string) => [...html.matchAll(/data-key="([^"]+)"/g)].map((m) => m[1]);
  const list = keys(featureSection(snap, true));
  expect(list.length).toBeGreaterThan(0);
  expect(keys(featureTable(snap))).toEqual(list);
  const records = demoLaneRead(Date.parse(snap.at), snap);
  const receipts = records.receipts.map(parseReceipt);
  expect(receipts.reduce((n, r) => n + (r?.plans_requested ?? 0), 0)).toBe(records.latency.length);
  const evidence = new Map(snap.cases.flatMap((k) => k.evidence.map((e) => [e.id, e.at] as const)));
  const triage = snap.activity.find((a) => a.id === "act/triage");
  expect(triage?.evidence).toContain("ev/ct-u-backup");
  for (const a of snap.activity)
    for (const id of a.evidence) {
      const at = evidence.get(id);
      if (at) expect(Date.parse(a.at), `${a.id} ${id}`).toBeGreaterThanOrEqual(Date.parse(at));
    }
});

it("M3: every #ev-* href on the demo case resolves to an existing id at ?t=19 and across all recorded timestamps", async () => {
  let t = 0;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    board: { total: 120, critical: 10 },
  });
  const checkFrame = async (label: string) => {
    const snap = await c.scenario?.snapshot();
    const k = snap?.cases[0];
    if (!k) throw new Error(`expected case at ${label}`);
    const evIds = new Set(k.evidence.map((e) => e.id));
    for (const actor of k.actors) {
      for (const ref of actor.evidence) {
        expect(evIds.has(ref), `${label}: actor ${actor.actor_id} cites missing evidence ${ref}`).toBe(true);
      }
    }
    const res = await c.serve({
      method: "GET",
      url: `/c/${k.case_id}`,
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    expect(res.status, label).toBe(200);
    const html = typeof res.body === "string" ? res.body : Buffer.from(res.body).toString("utf8");
    const ids = new Set([...html.matchAll(/\bid="(ev-[A-Za-z0-9_-]+)"/g)].map((m) => m[1]));
    const hrefs = [...html.matchAll(/href="#(ev-[A-Za-z0-9_-]+)"/g)].map((m) => m[1] as string);
    expect(hrefs.length, `${label}: expected evidence links`).toBeGreaterThan(0);
    const missing = [...new Set(hrefs.filter((h) => !ids.has(h)))];
    expect(missing, `${label}: dangling #ev-* anchors`).toEqual([]);
    return { html, ids, hrefs };
  };

  // ?t=19 (CASE_OPEN_S = FIRST_CALL_S + 19): ev-ct-u-b0t does not exist yet and must not be linked.
  t = CASE_OPEN_S;
  const at19 = await checkFrame("?t=19 (CASE_OPEN_S)");
  expect(at19.ids.has("ev-ct-u-b0t")).toBe(false);
  expect(at19.hrefs).not.toContain("ev-ct-u-b0t");

  // ?t=20 (FIRST_CALL_S + 20): ev-ct-u-b0t arrives and is both linked and present as a target.
  t = FIRST_CALL_S + 20;
  const at20 = await checkFrame("?t=20 (FIRST_CALL_S+20)");
  expect(at20.ids.has("ev-ct-u-b0t")).toBe(true);
  expect(at20.hrefs).toContain("ev-ct-u-b0t");

  // Walk every milestone timestamp through the full recording.
  const milestones = [
    CASE_OPEN_S,
    FIRST_CALL_S + 20,
    FIRST_CALL_S + 30,
    FIRST_CALL_S + 40,
    CASE_OPEN_S + 24,
    CASE_OPEN_S + 28,
    FIRST_CALL_S + 52,
    FIRST_CALL_S + 58,
    FIRST_CALL_S + 62,
    0,
    PLAN_READY_S,
    65,
    98,
    114,
    130,
    161,
    165,
    172,
    192,
    226,
    254,
    289,
  ];
  for (const s of milestones) {
    t = s;
    await checkFrame(`t=${s}`);
  }
});
