import { describe, expect, it } from "vitest";
import { summarizeRegionalCoverage } from "../../install/regional-audit.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { CONSOLE_CSS } from "../css.js";
import { CASE_CSS } from "../css-case.js";
import { CASE_SUMMARY_CSS } from "../css-case-summary.js";
import { NOW_CSS } from "../css-now.js";
import { PLAN_CSS } from "../css-plan.js";
import { type ShellInput, shell, TABS } from "../html.js";
import type { PlanView } from "../model/cases.js";
import type { LiveAudit } from "../model/live-audit.js";
import { planBlocks } from "../plan/words.js";
import { routeMetaByKey } from "../route-registry.js";
import { RAIL_WORDS } from "../words/rail.js";
import { liveHead, liveSections, segments } from "./now.js";
import { planHtml } from "./plan.js";

const base: ShellInput = {
  title: "Home",
  nonce: "bm9uY2U=",
  instance: "wardensec",
  role: "keeper",
  active: "now",
  body: "<h1>Home</h1>",
};
const page = (over: Partial<ShellInput> = {}) => shell({ ...base, ...over });

describe("rail dock and grouped navigation", () => {
  it("places the rail and its context inside one dock before the content", () => {
    const out = page({ active: "findings" });
    const dock = out.indexOf('<div class="rail-dock">');
    const nav = out.indexOf('<nav class="sidebar" id="main-nav" aria-label="Main">');
    const ctx = out.indexOf('<div class="rail-context">');
    const content = out.indexOf('<div class="content">');
    expect(dock).toBeGreaterThan(-1);
    expect(nav).toBeGreaterThan(dock);
    expect(ctx).toBeGreaterThan(nav);
    expect(content).toBeGreaterThan(ctx);
    expect(out).toContain('<nav class="section-tabs" aria-label="Risks">');
    expect(out.slice(ctx, content)).toContain('class="rail-shortcuts"');
  });

  it("keeps six literal main links in order with one separator and group labels", () => {
    const out = page();
    const rail = out.slice(out.indexOf('class="sidebar"'), out.indexOf('<div class="content">'));
    const order = [...rail.matchAll(/<span class="rail-item">.*?<a href="([^"]*)"/g)].map((m) => m[1]);
    expect(order).toEqual(["/", "/posture", "/cases", "/defend", "/runs", "/settings"]);
    expect(rail.match(/class="nav-rule"/g)).toHaveLength(1);
    expect(rail).toContain("Monitor");
    expect(rail).toContain("System");
    expect(rail.match(/class="wd-icon"/g)).toHaveLength(6);
    expect(rail).toContain('<span class="rail-item">');
    // Direct text first inside each link.
    expect(rail).toContain('<a href="/" aria-current="page">Home</a>');
    expect(rail).toContain('<a href="/cases">Cases');
  });

  it("draws the same rail for viewer and approver", () => {
    const rail = (role: "keeper" | "viewer") => {
      const out = page({ role });
      return out.slice(out.indexOf('class="sidebar"'), out.indexOf('<div class="sidebar-foot"'));
    };
    expect(rail("viewer")).toEqual(rail("keeper"));
  });

  it("adds only missing shortcuts, deduplicated, with no second current link", () => {
    const out = page({ active: "findings" });
    const ctx = out.slice(out.indexOf('<div class="rail-context">'), out.indexOf('<div class="content">'));
    // Findings is already a family tab, so it is not repeated as a shortcut.
    expect(ctx.match(/href="\/findings"/g)).toHaveLength(1);
    expect(ctx).toContain('href="/needs"');
    expect(ctx).toContain('href="/install"');
    expect(ctx).toContain('href="/install/reference/health"');
    expect(ctx).toContain('href="/rules"');
    expect(ctx.indexOf('href="/findings"')).toBeLessThan(ctx.indexOf('href="/cases"'));
    expect(ctx.indexOf('href="/install"')).toBeGreaterThan(ctx.indexOf('href="/settings"'));
    expect(ctx.match(/aria-current="page"/g)).toHaveLength(1);
  });

  it("nests the five common links under their primary destinations", () => {
    for (const active of ["now", "cases", "defend"] as const) {
      const out = page({ active });
      const dock = out.slice(out.indexOf('<div class="rail-dock">'), out.indexOf('<div class="sidebar-foot"'));
      const hrefs = [...dock.matchAll(/<a href="([^"]+)"/g)].map((m) => m[1]);
      expect(hrefs, active).toEqual([
        "/",
        "/needs",
        "/posture",
        "/findings",
        "/cases",
        "/defend",
        "/runs",
        "/settings",
        "/install",
        "/install/reference/health",
        "/rules",
      ]);
    }
  });

  it("adds no context links for null active or setup-only screens", () => {
    expect(page({ active: null })).not.toContain("rail-context");
    expect(page({ setupOnly: true, active: "settings" })).not.toContain("rail-context");
  });

  it("retains family tabs, counts and the Agents anchor", () => {
    const out = page({ active: "install", counts: { findings: 3 } });
    expect(out).toContain('<a href="/install" aria-current="page">Install</a>');
    expect(out).toContain('<a href="/agents">Agents</a>');
    const findings = page({ active: "findings", counts: { findings: 3 } });
    expect(findings).toContain('<a href="/findings" aria-current="page">Findings <span class="count">3</span></a>');
  });
});

describe("shared visual contract", () => {
  it("declares the shared aliases once beside the brand tokens with no new hex", () => {
    for (const alias of [
      "--bg-canvas:var(--wd-bg)",
      "--bg-surface:var(--wd-surface)",
      "--radius-card:var(--r)",
      "--font-sans:var(--sans)",
      "--font-mono:var(--mono)",
    ]) {
      expect(CONSOLE_CSS).toContain(alias);
    }
    for (const css of [NOW_CSS, CASE_CSS, CASE_SUMMARY_CSS, PLAN_CSS]) {
      expect(css).not.toMatch(/#[0-9A-Fa-f]{3,8}\b/);
    }
    expect(CONSOLE_CSS.replace(/input:-webkit-autofill[^{]*\{[^}]*\}/g, "")).not.toMatch(/gradient\(|filter:/);
  });

  it("styles the dock, inset containment meter, needs tiles and elevated plan action", () => {
    expect(CONSOLE_CSS).toContain(".rail-dock{");
    expect(CONSOLE_CSS).toContain(".rail-context{");
    expect(CONSOLE_CSS).toContain(".rail-item{display:contents}");
    expect(NOW_CSS).toContain(".band-grid .segs:not(.steps){gap:var(--s-05)");
    expect(NOW_CSS).not.toContain(".band-grid .segs:not(.steps){gap:0");
    expect(NOW_CSS).toContain(".now-sect.needs .items.shared-urgency{display:grid");
    expect(CASE_SUMMARY_CSS).toContain(".case-plan-act{");
    expect(CASE_SUMMARY_CSS).toContain("background:var(--bg-2)");
    expect(PLAN_CSS).toContain(".step-attention{");
    expect(PLAN_CSS).toContain("var(--wd-caution)");
  });

  it("keeps the containment meter honest at zero and partial", () => {
    expect(segments(0, 0, "0 of 0 contained")).toBe("");
    const partial = segments(3, 7, "3 of 7 contained");
    expect(partial).toContain('aria-label="3 of 7 contained"');
    expect(partial.match(/class="on"/g)).toHaveLength(3);
  });
});

function fakePlan(lookAlike: boolean): PlanView {
  const step = {
    n: 1,
    stage: "contain",
    tranche: "now",
    entry: "lineage",
    evidence: "indexed",
    actor_ids: [],
    act: "aws.iam.user.fence",
    target: {
      cloud: "aws",
      type: "iam.user",
      arn: "arn:aws:iam::111122223333:user/ci-deploy",
      account: "111122223333",
    },
    facts: lookAlike ? { look_alike_of: "arn:aws:iam::111122223333:user/ci-deploy-2" } : {},
    binding: { target_identity: "x", forward: [], inverse_rule: "r", class_inputs_sha256: "a".repeat(64) },
    time_box_s: 3600,
    class: "standard",
    dry_run: { method: "aws_dryrun", outcome: "already", at: "2026-10-19T14:00:00Z" },
    undo: { inverse_rule: "r", preview: "Undo it." },
    caveats: [],
    effective: "complete",
    because: { statement_ids: [], events: [] },
  };
  const plan = {
    v: 1,
    ctx: "x",
    kind: "x",
    plan_id: "01AAAAAAAAAAAAAAAAAAAAAAAA",
    case_id: "b".repeat(64),
    case_sha256: "a".repeat(64),
    instance_id: "wardensec",
    hub_account_id: "111122223333",
    created: "2026-10-19T14:00:00Z",
    expires_at: "2026-10-19T15:00:00Z",
    steps: [step],
    follow: null,
    keeper_tasks: [],
    caps: {},
    class: "standard",
    preview: ["(1) Fence user ci-deploy."],
    drill: false,
    nonce: "n",
    verifier_build: "b",
  };
  return {
    plan_id: "01AAAAAAAAAAAAAAAAAAAAAAAA",
    plan_sha256: "a".repeat(64),
    case_id: "b".repeat(64),
    stage: "contain",
    title: ["Contain the case."],
    plan,
    execution: {
      state: "drafted",
      signed_at: null,
      signed_by: null,
      steps: [{ n: 1, status: "pending", started_at: null, finished_at: null, result: null, evidence: [] }],
      follow: null,
    },
    supersedes: null,
  } as unknown as PlanView;
}

describe("look-alike step warning", () => {
  const controls = {
    ready: { ok: true },
    lock: null,
    intent: () => "intent",
    signer: true,
  } as unknown as Parameters<typeof planHtml>[0];

  it("wraps the note group in step-attention on the case and on the plan page", () => {
    const now = new Date("2026-10-19T14:05:00Z");
    const onCase = planHtml(controls, fakePlan(true), now, { heading: "h3" });
    expect(onCase).toContain('<div class="step-attention">');
    expect(onCase).toContain('<p class="step-note muted">');
    expect(onCase).toContain("compare the full name before you sign.");
    const onPlan = planHtml(controls, fakePlan(true), now, { heading: "h2" });
    expect(onPlan).toContain('<div class="step-attention">');
    expect(onPlan).toContain('<p class="step-note muted">');
    expect(onPlan).toContain("compare the full name before you sign.");
  });

  it("adds no attention wrapper without a look-alike, keeping one note per warning", () => {
    const now = new Date("2026-10-19T14:05:00Z");
    const onCase = planHtml(controls, fakePlan(false), now, { heading: "h3" });
    expect(onCase).not.toContain("step-attention");
    const onPlan = planHtml(controls, fakePlan(false), now, { heading: "h2" });
    expect(onPlan).not.toContain("step-attention");
  });

  it("emits one literal muted note paragraph per authored note on both branches, outside the technical fold", () => {
    const now = new Date("2026-10-19T14:05:00Z");
    const view = fakePlan(true);
    const authored = planBlocks(view.plan).steps.reduce((n, b) => n + b.notes.length, 0);
    expect(authored).toBeGreaterThan(0);
    for (const heading of ["h3", "h2"] as const) {
      const html = planHtml(controls, view, now, { heading });
      expect(html.match(/<p class="step-note muted">/g) ?? [], heading).toHaveLength(authored);
      expect(html, heading).not.toContain('<ul class="step-notes">');
      const fold = html.indexOf('<details class="step-more">');
      if (fold > -1) expect(html.lastIndexOf('<p class="step-note muted">', fold), heading).toBeGreaterThan(-1);
      const attention = html.slice(html.indexOf('<div class="step-attention">'));
      expect(attention, heading).toContain('<p class="step-note muted">');
    }
  });
});

const ruleBody = (css: string, selector: string): string => {
  const at = css.indexOf(`${selector}{`);
  return at < 0 ? "" : css.slice(at, css.indexOf("}", at));
};

describe("each reviewed cascade and ground is held on its own element", () => {
  it("gives desktop rail links the 40px inset and height after the generic nav rule, with the icon above the ground", () => {
    const rule = ".rail-dock .nav .rail-item>a{padding-inline-start:var(--s-10);height:var(--h-bar)}";
    expect(CONSOLE_CSS).toContain(rule);
    expect(CONSOLE_CSS.indexOf(rule)).toBeGreaterThan(CONSOLE_CSS.indexOf(".nav a{"));
    expect(CONSOLE_CSS).toContain("@media (min-width:861px)");
    expect(ruleBody(CONSOLE_CSS, ".rail-dock .rail-item>.wd-icon")).toContain("z-index:1");
    expect(ruleBody(CONSOLE_CSS, ".rail-dock .rail-item>.wd-icon")).toContain("pointer-events:none");
  });

  it("keeps the attack metrics strip on the inset ground, distinct from the attack surface", () => {
    expect(NOW_CSS).toContain(".now-ember .band-grid{background:var(--bg-inset)");
    expect(NOW_CSS).toContain(".now-ember{background:var(--attack-fill)");
  });

  it("elevates the decision action itself and keeps it before the steps", () => {
    const body = ruleBody(CASE_SUMMARY_CSS, ".case-plan-act");
    expect(body).toContain("background:var(--bg-2)");
    expect(body).toContain("border-top:2px solid var(--line-3)");
    const controls = {
      ready: { ok: true },
      lock: null,
      intent: () => "intent",
      signer: true,
    } as unknown as Parameters<typeof planHtml>[0];
    const html = planHtml(controls, fakePlan(true), new Date("2026-10-19T14:05:00Z"), { heading: "h3" });
    expect(html.indexOf('<div class="case-plan-act">')).toBeGreaterThan(-1);
    expect(html.indexOf('<div class="case-plan-act">')).toBeLessThan(html.indexOf('<ol class="steps"'));
  });

  it("draws a visible dot at every clock step", () => {
    const body = ruleBody(CASE_CSS, "main .cc-clock li.clock-step::before");
    expect(body).toContain('content:""');
    expect(body).not.toContain("content:none");
    expect(body).toContain("width:8px");
    expect(body).toContain("height:8px");
    expect(body).toContain("background:var(--fg-1)");
  });

  it("hides group labels and shortcuts on narrow screens and wraps the family row with 4px insets", () => {
    expect(CONSOLE_CSS).toContain(".rail-dock .nav-group-label{display:none}");
    expect(CONSOLE_CSS).toContain(".rail-dock .rail-shortcuts{display:none}");
    expect(CONSOLE_CSS).toContain(".rail-context>.section-tabs a{min-height:var(--h-nav);padding-inline:var(--s-1)}");
    expect(CONSOLE_CSS).toContain(
      ".rail-context>.section-tabs a[aria-current]{background:transparent;text-decoration:underline",
    );
    const narrow = CONSOLE_CSS.slice(CONSOLE_CSS.lastIndexOf("@media (max-width:860px)"));
    expect(narrow).toContain("flex-wrap:wrap");
    expect(narrow).toContain("overflow:visible");
    expect(narrow).toContain("gap:var(--s-1)");
  });

  it("keeps the entire nested navigation in one scrollable column without relying on subgrid", () => {
    expect(CONSOLE_CSS).toContain(".rail-dock>.sidebar{position:static;align-self:stretch;height:auto}");
    expect(CONSOLE_CSS).toContain(".rail-dock>.sidebar>*{flex-shrink:0}");
    expect(CONSOLE_CSS).toContain("overflow-x:hidden;overflow-y:auto");
    expect(CONSOLE_CSS).toContain(".rail-context a,.rail-dock .nav a,.sidebar .nav a{scroll-margin-block:var(--s-2)}");
  });

  it("keeps the whole dock out of print so main starts the first page", () => {
    expect(CONSOLE_CSS).toContain(".rail-dock{display:none!important}");
    expect(CONSOLE_CSS.indexOf(".rail-dock{display:none!important}")).toBeGreaterThan(
      CONSOLE_CSS.indexOf(".rail-dock{display:grid"),
    );
  });

  it("stacks the phone clock in one column after the desktop tracks", () => {
    expect(CASE_CSS).not.toContain("ol.clock-steps{grid-template-columns:repeat(2");
    const phone = "@media (max-width:599px){main .cc-clock ol.clock-steps{grid-template-columns:minmax(0,1fr)}";
    expect(CASE_CSS).toContain(phone);
    expect(CASE_CSS.indexOf(phone)).toBeGreaterThan(
      CASE_CSS.indexOf("main .cc-clock ol.clock-steps{display:grid;grid-template-columns:repeat(4"),
    );
  });

  it("lets every step status change the row ground and left edge over the base row, in a 32px track with a raised number", () => {
    expect(PLAN_CSS).toContain(":where(.plan,.case-plan) ol:where(.steps) li.step{background:var(--bg-inset)");
    expect(CASE_SUMMARY_CSS).toContain(
      ":where(main .cc-response .case-plan ol.steps) li.step{background:var(--bg-inset)",
    );
    expect(PLAN_CSS).toContain(".step[data-status=running]{border-left-color:var(--fg-1);background:var(--bg-2)}");
    expect(PLAN_CSS).toContain(".step[data-status=done]{border-left-color:var(--line-3);background:var(--bg-1)}");
    expect(PLAN_CSS).toContain(".step[data-status=failed]{border-left-color:var(--fg-1);background:var(--bg-1)}");
    expect(PLAN_CSS).toContain(
      ".step.changed,.step[data-status].changed{outline:2px solid var(--line-3);outline-offset:0}",
    );
    expect(PLAN_CSS.indexOf(".step.changed,")).toBeGreaterThan(PLAN_CSS.indexOf(".step[data-status=failed]{"));
    expect(PLAN_CSS).not.toMatch(/\.step\[data-status=[^\]]+\]\.changed\{[^}]*background:/);
    expect(CASE_CSS).toContain(".cc .fresh,.cc .changed:where(:not(.step)){background:var(--bg-2)}");
    expect(CASE_CSS).not.toContain(".cc .fresh,.cc .changed{background:");
    expect(PLAN_CSS).toContain(
      "main .plan ol.steps li.step{grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-3);padding:var(--s-3);margin:0 0 var(--s-2)}",
    );
    expect(PLAN_CSS).toContain(
      "@media (max-width:720px){.step,main .plan ol.steps li.step{grid-template-columns:32px minmax(0,1fr)}",
    );
    expect(CASE_SUMMARY_CSS).toContain(
      "ol.steps li.step{grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-2);padding:var(--s-3);margin:0 0 var(--s-2)}",
    );
    expect(CASE_SUMMARY_CSS).toContain(
      "[data-plan-state=drafted] ol.steps li.step{grid-template-columns:32px minmax(0,1fr)}",
    );
    for (const css of [PLAN_CSS, CASE_CSS]) {
      const badge = ruleBody(css, ".step-n");
      expect(badge).toContain("width:var(--s-6)");
      expect(badge).toContain("height:var(--s-6)");
      expect(badge).toContain("background:var(--bg-2)");
    }
  });

  it("orders the home measures so the narrowest band wins, and keeps the needs tile and its chevron", () => {
    const mid = NOW_CSS.indexOf("@media (max-width:1100px){.now-ember .band-grid{grid-template-columns:repeat(2");
    const phone = NOW_CSS.indexOf("@media(max-width:640px){.now-ember .band-grid{grid-template-columns:repeat(2");
    const tiny = NOW_CSS.indexOf("@media(max-width:359px){.now-ember .band-grid{grid-template-columns:minmax(0,1fr)}");
    expect(mid).toBeGreaterThan(-1);
    expect(phone).toBeGreaterThan(mid);
    expect(tiny).toBeGreaterThan(phone);
    expect(NOW_CSS).not.toContain(".item.need{background:transparent");
    expect(NOW_CSS).toContain('.item.need>.act:only-child::after{content:"›"');
    expect(NOW_CSS).toContain(
      ".now-sect.needs .shared-urgency>.item.need{min-width:0;grid-template-columns:minmax(0,1fr);gap:var(--s-2);padding:var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-1)",
    );
  });

  it("lays the case facts out four, then two, then one", () => {
    expect(CASE_CSS).toContain(".case-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr))");
    expect(CASE_CSS).toContain("@media (max-width:1100px){.case-facts{grid-template-columns:repeat(2,minmax(0,1fr))}}");
    expect(CASE_CSS).toContain("@media (max-width:600px){.case-facts{grid-template-columns:minmax(0,1fr)}}");
  });

  it("takes shortcut paths and labels from the route registry and family tabs", () => {
    const out = page({ active: "now" });
    const ctx = out.slice(out.indexOf('<div class="rail-context">'), out.indexOf('<div class="content">'));
    const rows = [...ctx.matchAll(/<div class="rail-context">([\s\S]*?)<\/div>/g)].flatMap((group) =>
      [...(group[1] ?? "").matchAll(/<a href="([^"]*)">([^<]*)/g)].map((m) => [m[1], m[2]]),
    );
    const tab = (key: string) =>
      Object.values(TABS)
        .flat()
        .find(([k]) => k === key);
    const needs = routeMetaByKey("needs");
    const install = tab("install");
    expect(needs).toBeDefined();
    expect(install).toBeDefined();
    expect(rows).toEqual([
      [needs?.path, needs?.name],
      [tab("findings")?.[1], tab("findings")?.[2]],
      [install?.[1], install?.[2]],
      [`${install?.[1]}/reference/health`, RAIL_WORDS.health_link],
      [tab("rules")?.[1], tab("rules")?.[2]],
    ]);
  });
});

describe("the audit header and the containment count", () => {
  const NOW_MS = Date.parse("2026-10-19T14:05:00Z");
  const iso = (ms: number) => new Date(ms).toISOString();
  const auditOf = (over: Partial<LiveAudit> = {}): LiveAudit => ({
    now: NOW_MS,
    receipts: [{ ended: iso(NOW_MS - 30_000) } as never],
    newestEvent: iso(NOW_MS - 60_000),
    oldestAgeS: 4,
    ready: true,
    scopeRead: true,
    scopes: [],
    regionalSummary: summarizeRegionalCoverage([]),
    ...over,
  });

  it("carries the reader dot and dividers between separated 24px measures on the audit branch", () => {
    const head = liveHead({} as never, NOW_MS, false, undefined, null, auditOf());
    expect(head).toContain('<span class="beat" aria-hidden="true"></span>');
    expect(head).toContain('<span class="sep" aria-hidden="true"></span>');
    expect(head).toContain("<span>Reader cycle");
    expect(head).toContain("<span>Queue wait 4 s</span>");
    expect(CONSOLE_CSS).toContain(".livehead>*:not(.beat):not(.sep){min-height:var(--s-6)");
    expect(ruleBody(CONSOLE_CSS, ".livehead .sep")).toContain("border-left:var(--hairline) solid var(--line-1)");
  });

  it("keeps the dot neutral when only the event age is known, and marks a reader behind", () => {
    const neutral = liveHead({} as never, NOW_MS, false, undefined, null, auditOf({ receipts: [] }));
    expect(neutral).toContain('<span class="beat quiet" aria-hidden="true"></span>');
    const behind = liveHead({} as never, NOW_MS, false, undefined, null, auditOf({ oldestAgeS: 685, ready: false }));
    expect(behind).toContain('<span class="beat stale" aria-hidden="true"></span>');
    expect(behind).toContain("Last AWS event");
  });

  it("puts the containment count above its meter", async () => {
    const START = Date.parse("2026-10-19T14:00:00Z");
    let wall = START;
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 40_000;
    const s = await sc.snapshot();
    const html = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const gridAt = html.indexOf('<dl class="band-grid">');
    const grid = html.slice(gridAt, html.indexOf("</dl>", gridAt));
    // The printed order stays meter then count for readers; the flex order draws the count above the meter.
    expect(grid).toMatch(/<span class="segs"[^>]*>(?:<i[^>]*><\/i>)+<\/span><span class="segs-n"/);
    expect(NOW_CSS).toContain(".band-grid dd:has(>.segs-n){display:flex;flex-direction:column");
    expect(ruleBody(NOW_CSS, ".band-grid .segs-n")).toContain("order:-1");
  });
});
