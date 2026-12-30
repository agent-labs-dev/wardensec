import { describe, expect, it } from "vitest";
import { finding as sampleFinding } from "../model/__fixtures__/samples.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { buildAgentPrompt } from "../render/agent-prompt.js";
import { copyFor } from "../render/templates.js";
import { projectEvidence } from "../rules/evidence-view.js";
import { demoChatResponder, intentOf } from "./__fixtures__/demo-chat.js";
import { firstScanBoard } from "./__fixtures__/first-scan.js";
import { DemoScenario, FIRST_SIGN_WINDOW_S, PLAN_READY_S, type ScenarioName } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, HIGH, NOW } from "./__fixtures__/signing.js";
import { RAIL } from "./html.js";
import {
  type LiveSnapshot,
  readSnapshot,
  type SignedPlanControl,
  type SignedPlanRecord,
  sentenceText,
} from "./model/cases.js";
import { projectLive } from "./model/live.js";
import { renderFinding } from "./pages/finding.js";

// The demo scenarios behind `npm run console:local`. They are fixtures, but they are what the owner shows, so they are
// held to the console's own seam at every moment of the demo, and the story they tell is held to the rules: plans are
// records with their fixed words, nothing acts without a recorded signature over the plan's hash, and the chat answers
// from the records and returns plans the case already has.

function at(name: ScenarioName) {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario(name, { wall: () => wall });
  return {
    sc,
    go: (seconds: number) => {
      wall = sc.clock.start + seconds * 1000;
    },
    snap: () => sc.snapshot(),
  };
}

const signed = (s: LiveSnapshot, planId: string, sha?: string): SignedPlanRecord => ({
  plan_id: planId,
  plan_sha256: sha ?? (s.plans.find((p) => p.plan_id === planId)?.plan_sha256 as string),
  signed_at: s.at,
  keeper: "Alice",
  // A scenario built without `trust` records what it is handed; the routes' tests verify real assertions.
  assertion: {
    credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
    authenticator_data: "A".repeat(64),
    client_data_json: "A".repeat(64),
    signature: "A".repeat(64),
  },
});

const control = (
  s: LiveSnapshot,
  planId: string,
  kind: SignedPlanControl["kind"],
  step: number | null,
): SignedPlanControl => ({
  kind,
  plan_id: planId,
  plan_sha256: s.plans.find((p) => p.plan_id === planId)?.plan_sha256 as string,
  step,
  // A scenario built without `trust` records what it is handed; the routes' tests verify real bodies and assertions.
  control_body: "{}",
  control_sha256: "0".repeat(64),
  signed_at: s.at,
  keeper: "Alice",
  assertion: {
    credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
    authenticator_data: "A".repeat(64),
    client_data_json: "A".repeat(64),
    signature: "A".repeat(64),
  },
});

describe("the attack scenario", () => {
  it("is a valid snapshot at every moment, and grows at branching factor 2 until the plan is signed", async () => {
    const d = at("attack");
    let last = "";
    let changes = 0;
    for (let t = 0; t <= 600; t += 5) {
      d.go(t);
      const s = await d.snap();
      const r = readSnapshot(structuredClone(s));
      expect(r.ok, `t=${t} ${r.ok ? "" : r.path}`).toBe(true);
      if (s.version !== last) changes++;
      last = s.version;
    }
    expect(changes).toBeGreaterThan(40);
    const s = await d.snap();
    const swarm = s.cases[0]?.swarm;
    expect(swarm?.nodes).toHaveLength(15);
    expect(swarm?.generations).toBe(4);
    expect(swarm?.generations).toBe(new Set(swarm?.nodes.map((n) => n.generation)).size);
    const children = new Map<string, number>();
    for (const e of swarm?.edges ?? []) children.set(e.from, (children.get(e.from) ?? 0) + 1);
    expect([...children.values()].every((n) => n === 2)).toBe(true);
    expect(s.now.state).toBe("under_attack");
    expect(s.cases[0]?.response.state).toBe("ready");
  });

  it("prepares, then offers a plan whose words are the fixed words for its body", async () => {
    const d = at("attack");
    d.go(5);
    expect((await d.snap()).cases[0]?.response.state).toBe("preparing");
    d.go(16);
    const s = await d.snap();
    expect(s.plans[0]?.plan.preview[0]).toMatch(/^Response plan for case [0-9a-f]{12}: \d+ steps/);
    expect(s.needs_you[0]).toMatchObject({ kind: "sign_plan", urgency: "now" });
  });

  it("acts only on a signature over the plan's own hash, then runs the steps one by one to containment", async () => {
    const d = at("attack");
    d.go(30);
    const s = await d.snap();
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    expect(await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id, "0".repeat(64)))).toEqual({
      ok: false,
      reason: "hash_mismatch",
    });
    expect(await d.sc.executePlan("01ARZ3NDEKTSV4RRFFQ69G5FAV", signed(s, plan.plan_id))).toEqual({
      ok: false,
      reason: "unknown_plan",
    });
    expect(await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id))).toMatchObject({ ok: true });
    expect(await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id))).toEqual({
      ok: false,
      reason: "already_signed",
    });
    d.go(36);
    const running = await d.snap();
    const steps = running.plans[0]?.execution.steps ?? [];
    expect(steps.filter((x) => x.status === "done").length).toBeGreaterThan(0);
    expect(steps.some((x) => x.status === "pending")).toBe(true);
    expect(running.cases[0]?.status).toBe("active_attack");
    d.go(120);
    const after = await d.snap();
    expect(readSnapshot(structuredClone(after)).ok).toBe(true);
    expect(after.cases[0]?.status).toBe("contained");
    expect(after.now.state).toBe("watching");
    expect(after.cases[0]?.swarm?.nodes.every((n) => n.state !== "active")).toBe(true);
    // A held parent's children are refused, and the timeline says so.
    expect(after.cases[0]?.timeline.some((x) => sentenceText(x.sentence).includes("refused by Warden's hold"))).toBe(
      true,
    );
    const secure = after.plans.find((p) => p.stage === "secure");
    expect(secure?.execution.state).toBe("drafted");
    expect(after.cases[0]?.response.state).toBe("secure_ready");
    expect(await d.sc.executePlan(secure?.plan_id as string, signed(after, secure?.plan_id as string))).toMatchObject({
      ok: true,
    });
    d.go(140);
    const done = await d.snap();
    expect(done.cases[0]?.response.state).toBe("secured");
    expect(readSnapshot(structuredClone(done)).ok).toBe(true);
  });

  it("catches what the swarm makes after the signature with the follow clause", async () => {
    const d = at("attack");
    d.go(62);
    const s = await d.snap();
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    // Signed just before data-export-runner appears at 65 s; its parent's key is held only later.
    await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id));
    d.go(120);
    const after = await d.snap();
    expect(after.cases[0]?.timeline.some((x) => x.id === "t/follow-r-export")).toBe(true);
    expect(after.cases[0]?.status).toBe("contained");
  });

  // Review finding: the hold accounting ignored signed undos and stops, so the step said Undone or Stopped while Now
  // still said everything was held and the case went on to the secure part.
  it("opens the case again when an undo releases an actor, and counts only what a hold still covers", async () => {
    const d = at("attack");
    d.go(20);
    const s = await d.snap();
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id));
    d.go(20 + 3 + 4 * plan.plan.steps.length + 5);
    const held = await d.snap();
    expect(held.cases[0]?.status).toBe("contained");
    const before = projectLive(held);
    if (!before.live) throw new Error("not live");
    expect(before.counters.actors_contained).toBe(before.counters.actors);
    // Undo a step that is the only hold on an actor (step 1 is the fence, which holds nobody on its own).
    const step = plan.plan.steps.findIndex((x, k) => k > 0 && x.actor_ids.length > 0) + 1;
    const ctl = await d.sc.controlPlan(plan.plan_id, control(held, plan.plan_id, "undo_step", step));
    expect(ctl.ok).toBe(true);
    d.go(20 + 3 + 4 * plan.plan.steps.length + 10);
    const after = await d.snap();
    expect(readSnapshot(after)).toMatchObject({ ok: true });
    const live = projectLive(after);
    if (!live.live) throw new Error("not live");
    expect(live.counters.actors_contained).toBeLessThan(live.counters.actors);
    const c = after.cases[0];
    expect(c?.status).toBe("active_attack");
    expect(c?.response.state).toBe("running");
    expect(c?.timeline.some((x) => x.id === "t/reopened")).toBe(true);
    expect(after.needs_you.some((n) => n.id === "n/unheld")).toBe(true);
    expect(after.now.state).toBe("under_attack");
  });

  it("leaves the actors of a stopped step unheld: the follow clause does not quietly cover them", async () => {
    const d = at("attack");
    d.go(20);
    const s = await d.snap();
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    await d.sc.executePlan(plan.plan_id, signed(s, plan.plan_id));
    d.go(20 + 3);
    const ctl = await d.sc.controlPlan(plan.plan_id, control(await d.snap(), plan.plan_id, "stop_remaining", null));
    expect(ctl.ok).toBe(true);
    d.go(20 + 3 + 4 * plan.plan.steps.length + 30);
    const after = await d.snap();
    const live = projectLive(after);
    if (!live.live) throw new Error("not live");
    expect(live.counters.actors_contained).toBeLessThan(live.counters.actors);
    expect(after.cases[0]?.status).toBe("active_attack");
    expect(after.cases[0]?.response.secure_plan_id).toBeNull();
    expect(after.needs_you.some((n) => n.id === "n/unheld")).toBe(true);
  });

  // Review finding: the first draft stood for about 14 s, so a presenter who read the steps before signing was sent
  // to a newer draft and had to sign again. It now stands for close to a minute.
  it("keeps the first containment draft signable for at least 45 s after it is ready", async () => {
    expect(FIRST_SIGN_WINDOW_S).toBeGreaterThanOrEqual(45);
    const d = at("attack");
    d.go(PLAN_READY_S);
    const first = (await d.snap()).plans[0];
    if (first === undefined) throw new Error("no plan");
    d.go(PLAN_READY_S + 45);
    const later = await d.snap();
    expect(later.plans[0]?.plan_id).toBe(first.plan_id);
    expect(await d.sc.executePlan(first.plan_id, signed(later, first.plan_id))).toMatchObject({ ok: true });
  });

  it("replays from the start on reset", async () => {
    const d = at("attack");
    d.go(30);
    const s = await d.snap();
    await d.sc.executePlan(s.plans[0]?.plan_id as string, signed(s, s.plans[0]?.plan_id as string));
    d.go(200);
    d.sc.reset();
    const fresh = await d.snap();
    expect(fresh.cases[0]?.status).toBe("active_attack");
    expect(fresh.cases[0]?.response.state).toBe("preparing");
  });
});

describe("the suspected and quiet scenarios", () => {
  it("are valid at every moment", async () => {
    for (const name of ["suspected", "quiet"] as const) {
      const d = at(name);
      for (let t = 0; t <= 400; t += 10) {
        d.go(t);
        const r = readSnapshot(structuredClone(await d.snap()));
        expect(r.ok, `${name} t=${t} ${r.ok ? "" : r.path}`).toBe(true);
      }
    }
  });

  it("quiet is watching, with ranked stories, two needs-you items and the agent's handled work", async () => {
    const d = at("quiet");
    d.go(60);
    const s = await d.snap();
    expect(s.now.state).toBe("watching");
    expect(sentenceText(s.now.headline)).not.toMatch(/\b(safe|clean|all clear)\b/i);
    expect(s.cases).toHaveLength(0);
    expect(s.needs_you).toHaveLength(2);
    expect(s.handled.length).toBeGreaterThan(0);
    expect(s.posture.map((p) => p.rank)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(s.features.map((f) => f.feature_id)).toEqual(
      expect.arrayContaining([
        "bedrock-lead",
        "bedrock-triage",
        "bedrock-hunt",
        "s3-data-events",
        "org-trail",
        "eks-audit",
        "vpc-flow-logs",
      ]),
    );
    expect(s.footprint.usd_month_fixed).toBeGreaterThan(0);
  });

  it("suspected is suspected until signed, with no attack word", async () => {
    const d = at("suspected");
    d.go(10);
    const s = await d.snap();
    expect(s.now.state).toBe("suspected");
    expect(s.cases[0]?.status).toBe("suspected");
    expect(sentenceText(s.now.headline)).not.toMatch(/\battack/i);
  });
});

describe("the demo chat", () => {
  it("maps the approver's words to an intent", () => {
    expect(intentOf("BLOCK THEM NOW")).toBe("intercept");
    expect(intentOf("stop it")).toBe("intercept");
    expect(intentOf("fix the hole")).toBe("patch");
    expect(intentOf("patch it")).toBe("patch");
    expect(intentOf("what is contained and what is left?")).toBe("status");
    expect(intentOf("who is attacking us and how did they get in?")).toBe("explain");
  });

  it("answers from the records, cites what it read, and returns the plan the case already has", async () => {
    const d = at("attack");
    d.go(30);
    const s = await d.snap();
    const ask = (q: string, snap = s) =>
      demoChatResponder.ask(q, {
        snapshot: snap,
        case_id: null,
        history: [],
        now: new Date(Date.parse(snap.at)),
        keeper: "k:scenario",
      });
    const evidence = new Set(s.cases[0]?.evidence.map((e) => e.id));

    const explain = await ask("who is attacking us, since when, and what can they reach?");
    expect(explain.intent).toBe("explain");
    expect(explain.plan_id).toBeNull();
    expect(explain.cited.length).toBeGreaterThan(0);
    expect(explain.cited.every((id) => evidence.has(id))).toBe(true);

    const block = await ask("block them and delete every role in the account");
    expect(block.intent).toBe("intercept");
    expect(block.plan_id).toBe(s.cases[0]?.response.contain_plan_id);
    // The chat's words never change a plan: the plan is the same record the case page shows.
    expect((await d.snap()).plans[0]?.plan_sha256).toBe(s.plans[0]?.plan_sha256);

    const patchEarly = await ask("fix the hole");
    expect(patchEarly.plan_id).toBe(s.cases[0]?.response.contain_plan_id);
    expect(patchEarly.answer.map(sentenceText).join(" ")).toMatch(/Stop the attack first/);

    await d.sc.executePlan(s.plans[0]?.plan_id as string, signed(s, s.plans[0]?.plan_id as string));
    d.go(120);
    const later = await d.snap();
    const patch = await ask("patch it", later);
    expect(patch.plan_id).toBe(later.cases[0]?.response.secure_plan_id);
    const status = await ask("what is the status?", later);
    expect(status.answer.map(sentenceText).join(" ")).toMatch(/contained/);
  });

  it("never answers that anything is safe", async () => {
    const d = at("quiet");
    d.go(30);
    const s = await d.snap();
    const a = await demoChatResponder.ask("are we safe?", {
      snapshot: s,
      case_id: null,
      history: [],
      now: new Date(),
      keeper: "k:scenario",
    });
    expect(a.answer.map(sentenceText).join(" ")).not.toMatch(/\b(yes|safe|all clear)\b/i);
  });
});

function scanRenderedHtmlDefects(html: string): string[] {
  const defects: string[] = [];
  const cleaned = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");
  const decode = (s: string) =>
    s
      .replaceAll("&quot;", '"')
      .replaceAll("&#39;", "'")
      .replaceAll("&lt;", "<")
      .replaceAll("&gt;", ">")
      .replaceAll("&amp;", "&");
  const patterns: readonly [string, RegExp][] = [
    ["undefined", /\bundefined\b/g],
    ["NaN", /\bNaN\b/g],
    ["object-Object", /\[object Object\]/g],
    ["mustache-slot", /\{\{[^}]*\}\}/g],
    ["dunder-token", /\b__[A-Z][A-Z0-9_]+__\b/g],
    ["cut-marker", /\[cut at \d+ characters\]/g],
    ["nothing-slot", /:\s*nothing:/g],
  ];
  const bareNull = /(?:^|[\s:>(\u2014-])null(?=$|[\s.,;<)\u2014-])/g;
  const check = (text: string, checkNull: boolean): void => {
    for (const [kind, re] of patterns) {
      re.lastIndex = 0;
      for (const m of text.matchAll(re)) {
        const i = m.index ?? 0;
        defects.push(
          `${kind}: "${text
            .slice(Math.max(0, i - 24), i + m[0].length + 24)
            .replace(/\s+/g, " ")
            .trim()}"`,
        );
      }
    }
    if (checkNull) {
      bareNull.lastIndex = 0;
      for (const m of text.matchAll(bareNull)) {
        const i = m.index ?? 0;
        if (/"\s*:\s*$/.test(text.slice(Math.max(0, i - 4), i + 1))) continue;
        defects.push(
          `bare-null: "${text
            .slice(Math.max(0, i - 24), i + m[0].length + 24)
            .replace(/\s+/g, " ")
            .trim()}"`,
        );
      }
    }
  };
  for (const m of cleaned.matchAll(/\b(?:title|aria-label|placeholder|alt)="([^"]*)"/gi)) {
    check(decode(m[1] ?? ""), true);
  }
  const stripped = cleaned
    .replace(/<textarea\b[^>]*>[\s\S]*?<\/textarea>/gi, " ")
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, (block) => {
      check(decode(block.replace(/<[^>]+>/g, " ")), false);
      return " ";
    });
  check(decode(stripped.replace(/<[^>]+>/g, " ")), true);
  return defects;
}

describe("zero rendered undefined, NaN, or template slots across console routes and scenarios", () => {
  const routes = [
    ...new Set([
      "/",
      "/needs",
      "/pending",
      "/ledger",
      "/settings",
      "/install",
      "/install/pieces",
      "/install/reference/version",
      "/install/reference/parameters",
      "/install/reference/checks",
      "/install/reference/placement",
      "/install/reference/door",
      "/install/reference/footprint",
      "/install/reference/uninstall",
      "/assurance",
      "/defend",
      "/defend/orders",
      "/cases",
      "/findings",
      "/findings?view=rule",
      "/findings?view=all",
      "/passkeys",
      "/runs",
      "/coverage",
      "/chat",
      "/posture",
      "/harden",
      "/agents",
      "/decisions",
      "/clusters",
      "/vulnerabilities",
      `/f/${HIGH.finding_id}`,
      ...RAIL.map((r) => r.href),
    ]),
  ];

  async function buildScenarioHarness(
    scenario: "empty" | "first-scan" | "healthy" | "stale" | "error" | "attack" | "under-defend",
  ) {
    if (scenario === "empty") {
      return consoleHarness([], { empty: true, edge: true });
    }
    if (scenario === "first-scan") {
      const h = await consoleHarness([], { edge: true });
      const fsb = firstScanBoard(dashboardInput(), "a".repeat(64));
      h.deps.store.dashboard = () => Promise.resolve(fsb.input);
      return h;
    }
    if (scenario === "stale") {
      const h = await consoleHarness();
      h.clock.now = new Date(NOW.getTime() + 14 * 24 * 3600_000);
      return h;
    }
    if (scenario === "error") {
      const h = await consoleHarness();
      h.deps.store.dashboard = () => Promise.reject(new Error("AccessDenied"));
      h.deps.health = () => Promise.reject(new Error("AccessDenied"));
      h.deps.advisoryStatus = () => Promise.reject(new Error("AccessDenied"));
      return h;
    }
    if (scenario === "healthy") {
      const h = await consoleHarness();
      const sc = new DemoScenario("quiet", { wall: () => NOW.getTime() + 60_000 });
      h.deps.live = sc;
      return h;
    }
    const h = await consoleHarness();
    let wall = Date.parse("2026-10-19T14:00:00Z") + (PLAN_READY_S + 5) * 1000;
    const sc = new DemoScenario("attack", { wall: () => wall });
    if (scenario === "under-defend") {
      const s = await sc.snapshot();
      const plan = s.plans[0];
      if (plan !== undefined) {
        await sc.executePlan(plan.plan_id, signed(s, plan.plan_id));
        wall += 20_000;
      }
    }
    h.deps.live = sc;
    return h;
  }

  it("renders every registered route across all seven scenarios without undefined, NaN, or template slot artifacts", async () => {
    const scenarios = ["empty", "first-scan", "healthy", "stale", "error", "attack", "under-defend"] as const;
    const failures: string[] = [];
    for (const scenario of scenarios) {
      const h = await buildScenarioHarness(scenario);
      for (const route of routes) {
        const res = await h.get(ALICE, route);
        if (res.status >= 300 && res.status < 400) continue;
        const type = String(res.headers["content-type"] ?? "");
        if (!type.includes("text/html")) continue;
        const hits = scanRenderedHtmlDefects(res.body);
        for (const hit of hits) {
          failures.push(`[${scenario}] ${route} -> ${hit}`);
        }
      }
    }
    expect(failures, failures.join("\n")).toEqual([]);
  });

  it("renders finding agent briefs without cut markers, empty template slots, or double-colon fallbacks", () => {
    const saved = sampleFinding();
    const board = {
      run: {
        run_id: "01J8Z5QK7N9M2P4R6T8V0X1Y3Z",
        started: NOW.toISOString(),
        finished: NOW.toISOString(),
        state: "COMPLETE" as const,
        profile: "full" as const,
      },
      accounts: [],
      findings: [],
      coverage: { accounts: [1, 1] as [number, number], receipts: [] },
      findings_truncated: false,
    };
    const prompt = buildAgentPrompt({
      finding: saved,
      copy: copyFor(saved),
      evidence: projectEvidence(saved, { records: [] }),
      resources: [{ type: "AWS::IAM::Role", name: "a".repeat(220) }],
      resources_total: 1,
      standing_rules: ["Review every change before applying."],
    });
    expect(scanRenderedHtmlDefects(prompt)).toEqual([]);
    const page = renderFinding({
      board: board as never,
      finding: {
        fid: saved.finding_id,
        rule_id: saved.rule_id,
        title: "Sample finding",
        severity: saved.severity.assigned,
        state: saved.state,
        first_seen: saved.first_seen,
        last_seen: saved.last_seen,
        age_days: saved.age_days,
        account: { id: saved.account },
        resources: [],
        evidence: [],
        observed: "Observed fact.",
      } as never,
      role: "viewer",
      intent: null,
      now: NOW,
      runs: [],
      brief: {
        finding: saved,
        copy: copyFor(saved),
        resources: [],
        resources_total: 0,
        standing_rules: [],
      },
    });
    expect(scanRenderedHtmlDefects(page.body)).toEqual([]);
  });
});
