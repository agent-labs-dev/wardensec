import { describe, expect, it } from "vitest";
import { finding } from "../../model/__fixtures__/samples.js";
import { DISPLAY_MAX_POINTS } from "../../normalise/handles.js";
import { dashboardInput, dashFid, HOSTILE_NAMES } from "../../render/__fixtures__/dashboard.js";
import { buildAgentPrompt } from "../../render/agent-prompt.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { copyFor } from "../../render/templates.js";
import { projectEvidence } from "../../rules/evidence-view.js";
import { PASS_THROUGH } from "../../rules/pass-through.js";
import { ALICE, BOB, CRITICAL, consoleHarness, HIGH, seedBoard, tail, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { IntentSigner } from "../intent.js";
import type { LiveSnapshot } from "../model/cases.js";
import { FINDING_TRAIL_BACK, resourceNameWords } from "../words/finding.js";
import { screenText } from "../words/plain.js";
import { run as foldRun, K1, Ledger, newKey, twoKeepers } from "./__fixtures__/authority.js";
import { NOW } from "./__fixtures__/console.js";
import {
  BRIEF_OPEN_LINES,
  type FindingPageInput,
  type RunState,
  renderFinding,
  stateSpans,
  trailBackOf,
} from "./finding.js";
import type { BoardFinding } from "./findings.js";

const board = () => sweepDashboardInput(DashboardInput.parse(dashboardInput()));

it("offers the scoped GuardDuty exception only when an open finding records an empty scope", () => {
  const i = input(dashFid(1));
  const saved = {
    ...finding(),
    rule_id: "V-002",
    region: "us-east-1",
    facts: { check: "gd_feature_off", optional_workloads: "none" },
    severity: { assigned: "low", floor: "low", ceiling: "medium", reasons: [] },
  } satisfies NonNullable<FindingPageInput["assessment"]>;
  const rendered = (workloads: string, open = true) =>
    renderFinding({
      ...i,
      finding: {
        ...i.finding,
        fid: saved.finding_id,
        severity: "low",
        state: open ? "OPEN" : "UNOBSERVED",
        rule_id: "V-002",
        title: "GuardDuty protection feature disabled",
      },
      assessment: { ...saved, facts: { ...saved.facts, optional_workloads: workloads } },
    }).body;
  const settings = 'href="/settings/change/guardduty.empty_region_exceptions"';
  const empty = screenText(rendered("none"));
  expect(rendered("none")).toContain(settings);
  expect(empty).toContain(`would cover in ${saved.account}:us-east-1, so the finding is Low.`);
  expect(empty).toContain("only while the scan still finds it empty");
  for (const body of [rendered("unread"), rendered("present"), rendered("none", false)]) {
    expect(body).not.toContain(settings);
    expect(body).toContain('href="/settings/change/guardduty.optional_protections"');
  }
});

it("sends secret-read and registry findings to their own runbooks", () => {
  const i = input(dashFid(1));
  const render = (rule: string) =>
    renderFinding({
      ...i,
      finding: { ...i.finding, rule_id: rule, runbook: "R-14", fix: "Review the named resource." },
    }).body;
  expect(render("V-018")).toContain('href="/runbooks/R-secret-reads"');
  expect(render("V-023")).toContain('href="/runbooks/R-registry-provenance"');
  for (const rule of ["V-018", "V-023"]) expect(render(rule)).not.toContain('href="/runbooks/R-14"');
});

function findingOf(b: DashboardInput, fid: string) {
  const f = b.findings.find((x) => x.fid === fid);
  if (f === undefined) throw new Error(`fixture has ${fid}`);
  return f;
}

function input(fid: string, over: Partial<FindingPageInput> = {}): FindingPageInput {
  const b = board();
  const runs: RunState[] = b.history.runs
    .slice(-30)
    .reverse()
    .map((r, i) => ({ run_id: r.run_id, started: r.started, state: i < 3 ? "NEW" : "absent" }));
  const finding = findingOf(b, fid);
  return {
    board: b,
    finding,
    runs,
    role: "viewer",
    intent: null,
    now: NOW,
    ...over,
  };
}

describe("the finding page's history", () => {
  it("collapses consecutive runs in one state, newest first", () => {
    const runs: RunState[] = [
      { run_id: "r5", started: "2026-09-10T06:00:00Z", state: "PERSISTING" },
      { run_id: "r4", started: "2026-09-09T06:00:00Z", state: "PERSISTING" },
      { run_id: "r3", started: "2026-09-08T06:00:00Z", state: "unreadable" },
      { run_id: "r2", started: "2026-09-07T06:00:00Z", state: "NEW" },
      { run_id: "r1", started: "2026-09-06T06:00:00Z", state: "absent" },
    ];
    expect(stateSpans(runs)).toEqual([
      { from: "2026-09-09T06:00:00Z", to: "2026-09-10T06:00:00Z", state: "PERSISTING", runs: 2 },
      { from: "2026-09-08T06:00:00Z", to: "2026-09-08T06:00:00Z", state: "unreadable", runs: 1 },
      { from: "2026-09-07T06:00:00Z", to: "2026-09-07T06:00:00Z", state: "NEW", runs: 1 },
      { from: "2026-09-06T06:00:00Z", to: "2026-09-06T06:00:00Z", state: "absent", runs: 1 },
    ]);
    expect(stateSpans([])).toEqual([]);
  });
});

describe("the finding page", () => {
  it("lead with the fix and fold field definitions", () => {
    const i = input(dashFid(1), { evidence: projectEvidence(finding(), { records: [] }) });
    const { body } = renderFinding(i);
    const fix = body.indexOf("How to fix it.");
    const fields = body.indexOf('<details class="fold" data-technical-record><summary>Technical record</summary>');
    expect(fix).toBeGreaterThan(body.indexOf("</h1>"));
    expect(fix).toBeLessThan(body.indexOf('<dl class="facts">'));
    expect(fields).toBeGreaterThan(fix);
    expect(body.slice(0, fields)).not.toContain("<h3>Evidence</h3>");
    expect(body).toContain('id="evidence"');
  });

  it("shows the public-address remedy before evidence", () => {
    const title = "EC2 instance has a public address";
    const copy = CHECK_COPY[`V-051::${title}`];
    const i = input(dashFid(1));
    const { body } = renderFinding({
      ...i,
      finding: { ...i.finding, rule_id: "V-051", title, what: copy?.what, fix: copy?.fix },
    });
    expect(body).toContain("Move the instance to a private subnet");
    expect(body.indexOf("How to fix it.")).toBeLessThan(body.indexOf('id="evidence"'));
  });

  it("shows the severity range and recorded modifiers only for the matching finding", () => {
    const i = input(dashFid(1));
    const saved = {
      ...finding(),
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["internet", "freshness"] },
    } satisfies NonNullable<FindingPageInput["assessment"]>;
    const boardFinding = { ...i.finding, fid: saved.finding_id, rule_id: saved.rule_id, severity: "critical" as const };
    const body = renderFinding({ ...i, finding: boardFinding, assessment: saved }).body;
    const why = screenText(body.split("<summary>Why this severity</summary>")[1]?.split("</details>")[0] ?? "");
    expect(why).toContain(
      "The rule's range is High to Critical. It starts at High; the modifiers below add up to 2 steps up, kept within the range. Assigned: Critical.",
    );
    expect(why).toContain("internet Reachable from the internet.");
    expect(why).toContain("freshness The rule marks this finding as time-sensitive.");
    expect(body).toContain('href="#evidence">See the cited inputs');
    const why_ = (assessment: NonNullable<FindingPageInput["assessment"]>) =>
      screenText(
        renderFinding({ ...i, finding: { ...boardFinding, severity: assessment.severity.assigned }, assessment })
          .body.split("<summary>Why this severity</summary>")[1]
          ?.split("</details>")[0] ?? "",
      );
    const fixed = why_({
      ...saved,
      severity: { floor: "high", ceiling: "high", assigned: "high", reasons: ["internet"] },
    });
    expect(fixed).toContain("The rule grades this finding High. Its range is that one grade, so no modifier moves it.");
    expect(fixed).not.toContain("internet");
    // Pinned to Info before calibration, which still records its modifiers: none of them is said to move it.
    const info = { floor: "info", ceiling: "info", assigned: "info", reasons: ["external_principal"] } as const;
    const history = why_({
      ...saved,
      facts: { before_install: true },
      severity: { ...info, reasons: [...info.reasons] },
    });
    expect(history).toContain("Shown at Info and never judged: every call it groups was made before Watch began.");
    expect(history).not.toContain("external_principal");
    const own = why_({ ...saved, facts: { install_own: true }, severity: { ...info, reasons: [...info.reasons] } });
    expect(own).toContain("Shown at Info and never judged: it is about Warden's own install.");
    expect(own).not.toContain("external_principal");
    // Modifiers that cancel to zero steps say so and still list each recorded modifier.
    const cancelled = why_({
      ...saved,
      severity: { floor: "low", ceiling: "high", assigned: "low", reasons: ["internet", "public_by_design:-1"] },
    });
    expect(cancelled).toContain(
      "The rule's range is Low to High. It starts at Low; the recorded modifiers cancel out. Assigned: Low.",
    );
    expect(cancelled).toContain("internet Reachable from the internet.");
    expect(cancelled).toContain("public_by_design:-1 Recorded as public on purpose in Settings (counts down).");
    // A grade the steps do not explain is stated as recorded, with no step claimed.
    const set = why_({ ...saved, severity: { floor: "low", ceiling: "high", assigned: "low", reasons: ["internet"] } });
    expect(set).toContain("The rule's range is Low to High. Assigned: Low. These modifiers were recorded:");
    expect(set).not.toContain("step");
    // Without recorded modifiers, the fallback prints one true sentence and never the starting-point line.
    const setNone = why_({ ...saved, severity: { floor: "low", ceiling: "high", assigned: "medium", reasons: [] } });
    expect(setNone).toContain("The rule's range is Low to High; assigned Medium, with no modifiers recorded.");
    expect(setNone).not.toContain("These modifiers were recorded:");
    expect(setNone).not.toContain("No modifier was recorded, so the grade is the rule's starting point.");
    const different = { ...boardFinding, severity: "high" as const };
    expect(renderFinding({ ...i, finding: different, assessment: saved }).body).not.toContain("Why this severity");
  });

  it("shows what, why and fix, names, evidence, verdict, runbook, prompt and history, all escaped", () => {
    const saved = finding();
    const evidence = projectEvidence(saved, { records: [] });
    const briefInput = {
      finding: saved,
      copy: copyFor(saved),

      resources: [],
      resources_total: 0,
      standing_rules: [],
    };
    const i = input(dashFid(1), { brief: briefInput, evidence });
    const f = i.finding;
    if (f.what === undefined || f.why === undefined || f.fix === undefined) {
      throw new Error("fixture V-004 carries its copy");
    }
    const brief = buildAgentPrompt({ ...briefInput, evidence });
    const body = renderFinding(i).body;
    expect(body).toContain(`<h1>${escHtml(f.title)}</h1>`);
    expect(body).not.toContain(`<p>${escHtml(f.observed)}</p>`);
    for (const text of [f.what, f.why, f.fix]) expect(body).toContain(escHtml(text));
    // The brief is text on the page, read before it is copied, folded when it is long; Copy takes it from the
    // element it names (client.ts). No empty field sits between the lead and the button.
    expect(body).toContain(`<pre class="prompt" id="agent-prompt" tabindex="0">${escHtml(brief)}</pre>`);
    expect(body).toContain('data-copy="agent-prompt" data-copy-from="agent-prompt">Copy the brief</button>');
    expect(body).not.toContain("<textarea");
    if (brief.split("\n").length > BRIEF_OPEN_LINES) expect(body).toContain('<details class="brief">');
    if (f.runbook !== undefined) {
      expect(body).toContain(
        // the runbook is a page of this console, not a repository.
        `<dt>Runbook</dt><dd><a href="/runbooks/${escHtml(f.runbook)}"><code>${escHtml(f.runbook)}</code></a></dd>`,
      );
    }
    // Estate names render through untrustedHtml: fenced, isolated, at the display name's full bound.
    expect(body).toContain(
      `<span class="name">${untrustedHtml(HOSTILE_NAMES.script, { max: DISPLAY_MAX_POINTS })}</span>`,
    );
    expect(body).toContain(
      `<span class="name">${untrustedHtml(resourceNameWords(HOSTILE_NAMES.arn), { max: DISPLAY_MAX_POINTS })}</span>`,
    );
    expect(body).not.toMatch(/>[et]\/[0-9A-Za-z]/);
    expect(body).toContain(
      '<span class="verdict v-contradicted">✗ disputed</span> · the caller is the user&#39;s own session',
    );
    expect(body).toContain("Across the last 30 runs");
    expect(body).toContain('<td class="num">3</td><td><span class="state st-NEW">new</span></td>');
    expect(body).toContain('<td class="num">27</td><td><span class="muted">not in that scan</span></td>');
    // The decision ledger is gone: the page lists no decisions.
    expect(body).not.toContain("Decisions on this finding");
    expect(body).not.toContain("/chat");
    for (const raw of [HOSTILE_NAMES.script, HOSTILE_NAMES.arn]) expect(body).not.toContain(raw);
    expect(body).not.toMatch(/<script/i);
    expect(body).not.toMatch(/\sstyle="/);
    expect(body).not.toContain("[REDACTED:");
    expect(body).not.toContain("<form");
    expect(body).not.toContain('name="intent"');
  });

  it("names a role session by its kind in words and its role and session, never its ARN", () => {
    const b = board();
    const f = b.findings[0] as (typeof b.findings)[number];
    const session = {
      ...f,
      resources: [
        {
          ...(f.resources[0] ?? { handle: "res-1" }),
          type: "AssumedRole",
          handle: "res-77",
          name: "arn:aws:sts::123456789012:assumed-role/ops-admin/alice",
        },
        {
          ...(f.resources[0] ?? { handle: "res-1" }),
          type: "AWS::IAM::Role",
          handle: "res-78",
          name: "arn:aws:iam::123456789012:role/ci-deployer",
        },
      ],
    };
    const page = renderFinding(input(f.fid, { finding: session })).body;
    const said = page.slice(page.indexOf("<h3>Resources</h3>"), page.indexOf("<h3>Evidence</h3>"));
    expect(said).toContain("<li>Role session ");
    expect(said).toContain("ops-admin/alice");
    expect(said).toContain("<li>IAM role ");
    expect(said).toContain("ci-deployer");
    expect(said).not.toContain("arn:");
    expect(said).not.toContain("Assumedrole");
  });

  it("names a resource by its kind in words and its name, and leaves out a verdict the finding does not carry", () => {
    const b = board();
    const named = b.findings.find((x) => x.verdict === undefined && x.resources.some((r) => r.type === "s3_bucket"));
    const bare = b.findings.find((x) => x.resources.some((r) => r.type === "guardduty_detector"));
    if (named === undefined || bare === undefined)
      throw new Error("fixture has a named bucket and a nameless detector");
    const page = renderFinding(input(named.fid)).body;
    const said = page.slice(page.indexOf("<h3>Resources</h3>"), page.indexOf("<h3>Evidence</h3>"));
    expect(said).toContain('<li>S3 bucket <span class="name">');
    expect(said).not.toContain("s3_bucket");
    expect(said).not.toContain("res-70");
    expect(page).not.toContain("<dt>Verdict</dt>");
    expect(page).not.toContain("not rated");
    // A nameless resource says its name is not in the run's record; its handle is per run and never printed.
    const bareBody = renderFinding(input(bare.fid)).body;
    expect(bareBody).toContain(
      '<li>GuardDuty detector <span class="muted">(its name is not in this run&#39;s record)</span></li>',
    );
    expect(bareBody).not.toContain("res-60");
    expect(bareBody.slice(bareBody.indexOf("<h3>Resources</h3>"), bareBody.indexOf("<h3>Evidence</h3>"))).not.toMatch(
      />res-60</,
    );
    expect(page).toContain(
      "The finding&#39;s evidence could not be read just now. The result is incomplete. Check the source scan in Runs.",
    );
  });

  // Not a problem and Accept all like this draft kernel records. The page's forms post to the authority draft route
  // with the finding's id, a reason and the days, under one intent for that route; nothing they carry is bound into the
  // body (the console reads the board). The older decision form and its quorum sentences went with it (the subjects of
  // the two tests this replaces).
  it("links a secret-read finding to the verification workflow", () => {
    const original = input(dashFid(2), { role: "keeper", intent: "review" });
    const body = renderFinding({ ...original, finding: { ...original.finding, rule_id: "V-018" } }).body;
    expect(body).toContain('href="/settings#secret-sync"');
  });

  it("gives an approver Not a problem and Accept all like this, each to a kernel draft, and nothing on a fixed finding", () => {
    const intents = new IntentSigner(Buffer.alloc(32, 3));
    const token = intents.issue("sub-op", AUTHORITY_DRAFT_FORM, NOW.getTime());
    const high = renderFinding(input(dashFid(2), { role: "keeper", intent: token })).body;
    expect(high).toContain('<form method="post" action="/authority/suppress/draft">');
    expect(high).toContain('<form method="post" action="/authority/accept_class/draft">');
    expect(high).not.toContain(`action="/${dashFid(2)}/draft"`);
    expect(high.match(new RegExp(`<input type="hidden" name="finding" value="${dashFid(2)}">`, "g"))?.length).toBe(2);
    for (const m of high.matchAll(/name="intent" value="([^"]+)"/g)) {
      expect(intents.verify(m[1], "sub-op", AUTHORITY_DRAFT_FORM, NOW.getTime())).toBe(true);
    }
    expect(high).toContain("<h3>Not a problem</h3>");
    expect(high).toContain("<h3>Accept all like this</h3>");
    // Below CRITICAL a suppression runs at most 30 days, a class 90.
    expect(high).toContain('id="suppress-days" name="days" min="1" max="30" step="1" value="30" required');
    expect(high).toContain('id="accept_class-days" name="days" min="1" max="90" step="1" value="30" required');
    expect(high).toContain('<input type="text" id="suppress-note" name="note" maxlength="200" required>');
    // Nothing a page could alter is offered as a field: no fingerprint, hash, rule or severity.
    expect(high).not.toMatch(/name="(fingerprint|ahash|rule_id|max_severity|scope|reason)"/);
    const critical = renderFinding(input(dashFid(1), { role: "keeper", intent: token })).body;
    expect(critical).toContain('id="suppress-days" name="days" min="1" max="90"');
    // V-002 is a rule no record may quiet: the page says so and offers no form.
    const never = renderFinding(input(dashFid(0), { role: "keeper", intent: token })).body;
    expect(never).toContain("This finding is one Warden never quiets");
    expect(never).not.toContain("<form");
    const resolved = board().findings.find((f) => f.state === "RESOLVED");
    if (resolved === undefined) throw new Error("fixture has a RESOLVED finding");
    const fixed = renderFinding(input(resolved.fid, { role: "keeper", intent: token })).body;
    expect(fixed).toContain("This finding is fixed: there is nothing to quiet.");
    expect(fixed).not.toContain("<form");
  });

  // a vulnerability is accepted for a closed reason, V-047 only one finding at a time.
  it("gives a vulnerability finding the kernel's reasons, and V-047 no Accept all", () => {
    const intents = new IntentSigner(Buffer.alloc(32, 3));
    const token = intents.issue("sub-op", AUTHORITY_DRAFT_FORM, NOW.getTime());
    const base = input(dashFid(2), { role: "keeper", intent: token });
    const as = (rule_id: string) => renderFinding({ ...base, finding: { ...base.finding, rule_id } }).body;
    const v47 = as("V-047");
    expect(v47).toContain('<select id="suppress-reason-code" name="reason_code" required>');
    for (const k of [
      "compensating_control",
      "not_affected",
      "withdrawn_by_source",
      "private_package",
      "false_positive",
    ]) {
      expect(v47).toContain(`<option value="${k}">`);
    }
    expect(v47).not.toContain('action="/authority/accept_class/draft"');
    expect(v47).toContain("at most 30 days");
    expect(v47).toContain('id="suppress-days" name="days" min="1" max="90"');
    const v46 = as("V-046");
    expect(v46).toContain('name="reason_code"');
    expect(v46).toContain('action="/authority/accept_class/draft"');
    // Any other rule keeps the original form: no reason field.
    expect(as("V-014")).not.toContain('name="reason_code"');
  });
});

describe("a trail-stop finding once the trail is started again", () => {
  const STOP = "5e6f7081-92a3-4b4c-8d5e-0000000000a1";
  const START = "5e6f7081-92a3-4b4c-8d5e-0000000000a2";
  const at = (m: number) => new Date(Date.parse("2026-11-14T04:09:46Z") + m * 60_000).toISOString();
  const STARTED = [
    "The call StartLogging at 04:11:16 UTC started the trail again; ",
    { estate: "ops-admin/ops" },
    " made it.",
  ];
  const span = (from: string, to: string) => ({ from, to });
  const kase = (over: Record<string, unknown> = {}) => ({
    status: "active_attack",
    evidence: [
      {
        id: `ev/t-${STOP}`,
        at: at(0),
        name: "StopLogging",
        event_id: STOP,
        account: "111122223333",
        region: "us-east-1",
        actor_ids: ["a/ip", "a/role", "a/sess"],
      },
      { id: `ev/t-${START}`, at: at(1.5), name: "StartLogging", event_id: START },
    ],
    actors: [
      { actor_id: "a/ip", kind: "source_ip", value: { estate: "203.0.113.9" } },
      { actor_id: "a/role", kind: "principal", value: { estate: "ops-admin" } },
      { actor_id: "a/sess", kind: "session", value: { estate: "ops-admin/ops" } },
    ],
    timeline: [{ id: `t/back-${START}`, at: at(1.5), cites: [`ev/t-${START}`, `ev/t-${STOP}`], sentence: STARTED }],
    ...over,
  });
  const snap = (...cases: Record<string, unknown>[]) => ({ cases }) as unknown as LiveSnapshot;
  const finding = { evidence: [`t/${STOP}`, "e/record"] } as unknown as BoardFinding;

  it("names the span from the stop it cites to the start an open case holds after it", () => {
    expect(trailBackOf(snap(kase()), finding)).toEqual({
      ...span(at(0), at(1.5)),
      stopped_by: { estate: "ops-admin/ops" },
      started: STARTED,
      off_again: null,
    });
    // The first start after the stop, across cases.
    const later = kase({ timeline: [{ id: `t/back-${START}`, at: at(9), cites: [`ev/t-${STOP}`], sentence: [] }] });
    expect(trailBackOf(snap(later, kase()), finding)).toMatchObject(span(at(0), at(1.5)));
    expect(trailBackOf(snap(kase(), later), finding)).toMatchObject(span(at(0), at(1.5)));
  });

  it("names who stopped it as the case names the stop's actors: its session, else its key, else its principal", () => {
    const stopActors = (ids: string[]) => kase({ evidence: [{ ...kase().evidence[0], actor_ids: ids }] });
    expect(trailBackOf(snap(stopActors(["a/role", "a/ip"])), finding)?.stopped_by).toEqual({ estate: "ops-admin" });
    expect(trailBackOf(snap(stopActors(["a/ip"])), finding)?.stopped_by).toBeNull();
    expect(trailBackOf(snap(stopActors([])), finding)?.stopped_by).toBeNull();
  });

  it("says nothing without a start after the stop, for a stop it does not cite, a call that is no stop, or a closed case", () => {
    expect(trailBackOf(null, finding)).toBeNull();
    expect(trailBackOf(snap(kase({ timeline: [] })), finding)).toBeNull();
    const step = (id: string, m: number, cites = [`ev/t-${STOP}`]) => ({ timeline: [{ id, at: at(m), cites }] });
    expect(trailBackOf(snap(kase(step(`t/back-${START}`, -1))), finding)).toBeNull();
    expect(trailBackOf(snap(kase(step("t/3", 1.5))), finding)).toBeNull();
    // A start that ended another stop's window says nothing of this one.
    expect(trailBackOf(snap(kase(step(`t/back-${START}`, 1.5, [`ev/t-${START}`]))), finding)).toBeNull();
    // While the case is dark on the stop's source from the stop or before, the trail is not back.
    const dark = (m: number) => ({ dark: [{ name: { estate: "trail:111122223333:us-east-1" }, from: at(m) }] });
    expect(trailBackOf(snap(kase(dark(0))), finding)).toBeNull();
    // Dark again after the start, on this case or any other open one: off again since then, never "on again".
    expect(trailBackOf(snap(kase(dark(5))), finding)).toMatchObject({ ...span(at(0), at(1.5)), off_again: at(5) });
    const elsewhere = { status: "suspected", evidence: [], timeline: [], actors: [], ...dark(7) };
    expect(trailBackOf(snap(kase(), elsewhere), finding)?.off_again).toBe(at(7));
    expect(trailBackOf(snap(kase(), { ...elsewhere, status: "closed" }), finding)?.off_again).toBeNull();
    expect(trailBackOf(snap(kase()), finding)?.off_again).toBeNull();
    // A finding citing two stops: both must have ended.
    const OTHER = "5e6f7081-92a3-4b4c-8d5e-0000000000a3";
    const two = { evidence: [`t/${STOP}`, `t/${OTHER}`] } as unknown as BoardFinding;
    const second = { id: `ev/t-${OTHER}`, at: at(1), name: "StopLogging", event_id: OTHER };
    expect(trailBackOf(snap(kase({ evidence: [kase().evidence[0], second] })), two)).toBeNull();
    const other = { evidence: ["t/5e6f7081-92a3-4b4c-8d5e-0000000000ff"] } as unknown as BoardFinding;
    expect(trailBackOf(snap(kase()), other)).toBeNull();
    const notStop = kase({ evidence: [{ id: `ev/t-${STOP}`, at: at(0), name: "CreateRole", event_id: STOP }] });
    expect(trailBackOf(snap(notStop), finding)).toBeNull();
    expect(trailBackOf(snap(kase({ status: "closed" })), finding)).toBeNull();
  });

  it("the page says first that logging was off and is on again, who stopped and started it, and the past-tense fix", () => {
    const back = {
      from: "2026-11-14T04:09:46Z",
      to: "2026-11-14T04:11:17Z",
      stopped_by: { estate: "ops-admin/ops" },
      started: STARTED,
      off_again: null,
    } as const;
    const i = input(dashFid(1), { back, now: new Date("2026-11-14T04:37:00Z") });
    const body = renderFinding(i).body;
    const card = body.slice(body.indexOf("</div>") + 6, body.indexOf("<dl"));
    expect(card).toContain("Logging was off from 04:09 UTC to 04:11 UTC and is on again.");
    expect(card).toContain("ops-admin/ops");
    expect(card).toContain(" stopped it. The call StartLogging at 04:11:16 UTC started the trail again; ");
    expect(body).toContain(i.finding.title);
    expect(body).toContain(`<b>How to fix it.</b> ${escHtml(FINDING_TRAIL_BACK.fix)}`);
    expect(body).not.toContain(escHtml(i.finding.fix ?? "-"));
    // On another day the times carry the date. With no case naming the stopper, the stop is not attributed.
    const later = renderFinding(input(dashFid(1), { back: { ...back, stopped_by: null }, now: NOW })).body;
    expect(later).toContain("Logging was off from 14 Nov 2026, 04:09 UTC to 14 Nov 2026, 04:11 UTC and is on again.");
    expect(later).not.toContain("stopped it.");
    // A window inside one minute is told to the second, with its date on another day.
    const short = { ...back, from: "2026-11-14T13:57:06Z", to: "2026-11-14T13:57:56Z" };
    expect(renderFinding(input(dashFid(1), { back: short, now: new Date("2026-11-14T14:30:00Z") })).body).toContain(
      "Logging was off from 13:57:06 UTC to 13:57:56 UTC and is on again.",
    );
    expect(renderFinding(input(dashFid(1), { back: short })).body).toContain(
      "Logging was off from 14 Nov 2026, 13:57:06 UTC to 14 Nov 2026, 13:57:56 UTC and is on again.",
    );
    // Started and stopped again: the span and that it is off again, and the rule's own fix.
    const again = renderFinding(
      input(dashFid(1), { back: { ...back, off_again: "2026-11-14T05:00:00Z" }, now: i.now }),
    ).body;
    expect(again).toContain(
      "Logging was off from 04:09 UTC to 04:11 UTC, was started again, and is off again since 05:00 UTC.",
    );
    expect(again).not.toContain("is on again");
    expect(again).not.toContain(escHtml(FINDING_TRAIL_BACK.fix));
    expect(again).toContain(`<b>How to fix it.</b> ${escHtml(i.finding.fix ?? "")}`);
    // While the window is open the page reads as it does for any finding: the rule's own fix, no window.
    const open = renderFinding(input(dashFid(1))).body;
    expect(open).not.toContain("Logging was off");
    expect(open).not.toContain(escHtml(FINDING_TRAIL_BACK.fix));
    expect(open).toContain(`<b>How to fix it.</b> ${escHtml(i.finding.fix ?? "")}`);
  });
});

it("names the signed setting that applies to the finding", () => {
  const fixture = input(dashFid(1));
  const instance = "i-0123456789abcdef0";
  const address = renderFinding({
    ...fixture,
    finding: {
      ...fixture.finding,
      rule_id: "V-051",
      title: "EC2 instance has a public address",
      resources: [{ type: "ec2_instance", name: instance, handle: "res-1" }],
    },
  });
  expect(address.body).toContain(`href="/settings/change/assets.public_by_design?instance=${instance}"`);
  expect(address.body).not.toContain("Warden policy");
  for (const [rule_id, type, name] of [
    ["V-014b", "ec2_instance", instance],
    ["V-014b", "v1/Service", "web/public"],
    ["V-014", "aws_db", "prod-db"],
  ] as const) {
    const result = renderFinding({
      ...fixture,
      finding: { ...fixture.finding, rule_id, resources: [{ type, name, handle: "res-1" }] },
    });
    expect(result.body).toContain(
      `href="/settings/change/assets.public_by_design?resource=${encodeURIComponent(name)}"`,
    );
  }
  const plan = renderFinding({
    ...fixture,
    finding: { ...fixture.finding, rule_id: "V-002", title: "GuardDuty protection feature disabled" },
  });
  expect(plan.body).toContain(
    'href="/settings/change/guardduty.optional_protections">GuardDuty optional protections</a>',
  );
});

describe("finding workflow: permalink, AWS deep link, Copy as ticket, re-check, and effective delay", () => {
  it("renders canonical permalink, AWS Console deep link, Copy as ticket block, and exact effective-delay notices", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const soloFold = foldRun(L);

    const { L: L2 } = twoKeepers();
    const pairFold = foldRun(L2);

    const i = input(dashFid(1), {
      role: "keeper",
      intent: "signed-intent-token",
      hostname: "console.wardensec.example.com",
      nextScanAt: "13 Sep 2026, 06:00 UTC",
      foldState: soloFold,
      finding: {
        ...input(dashFid(1)).finding,
        rule_id: "V-010",
        severity: "critical",
        region: "eu-central-1",
        resources: [{ type: "iam_role", handle: "res-12", name: "arn:aws:iam::123456789012:role/legacy-admin" }],
      },
    });
    const idTail = i.finding.fid.slice(2);
    const body = renderFinding(i).body;

    // Canonical permalink + Copy link button
    const expectedPermalink = `https://console.wardensec.example.com/findings/${idTail}`;
    expect(body).toContain(`id="finding-permalink"`);
    expect(body).toContain(expectedPermalink);
    expect(body).toContain('data-copy="finding-permalink"');
    expect(body).toContain(">Copy link</button>");

    // AWS Console deep link ("Open in the provider console")
    expect(body).toContain("data-aws-console-link>Open in the provider console</a>");
    expect(body).toContain("https://us-east-1.console.aws.amazon.com/iam/home#/roles/details/legacy-admin");

    // Copy as ticket summary + control
    expect(body).toContain('id="finding-ticket"');
    expect(body).toContain('data-copy="finding-ticket"');
    expect(body).toContain(">Copy as ticket</button>");
    const ticket = body.split('id="finding-ticket"')[1]?.split("</pre>")[0] ?? "";
    expect(ticket).toContain(i.finding.title);
    expect(ticket).toContain("Critical");
    expect(ticket).toContain("V-010");
    expect(ticket).toContain("eu-central-1");
    expect(ticket).toContain(expectedPermalink);

    // Reflection timing sentence
    expect(body).toContain("Closes when the next full scan no longer sees it; next full scan 13 Sep 2026, 06:00 UTC.");

    // Exact effective-delay notice on BOTH quieting forms (solo lock computed from kernel soloLockSeconds)
    expect(body).toContain('data-effective-delay="suppress"');
    expect(body).toContain('data-effective-delay="accept_class"');
    const soloSuppressDelay = body.split('data-effective-delay="suppress">')[1]?.split("</p>")[0] ?? "";
    const soloClassDelay = body.split('data-effective-delay="accept_class">')[1]?.split("</p>")[0] ?? "";
    expect(soloSuppressDelay).toMatch(/solo lock of \d+ hours?/i);
    expect(soloClassDelay).toMatch(/solo lock of \d+ hours?/i);

    // Multi-keeper roster shows pair immediacy from lockSeconds (different from solo lock).
    const pairBody = renderFinding({ ...i, foldState: pairFold }).body;
    const pairSuppressDelay = pairBody.split('data-effective-delay="suppress">')[1]?.split("</p>")[0] ?? "";
    expect(pairSuppressDelay).toContain("In effect immediately after all 2 approvals are signed.");
    expect(pairSuppressDelay).not.toContain("solo lock");
  });

  it("redirects after noting a fix for the next full scan and keeps the finding open on refresh", async () => {
    const h = await consoleHarness();
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    h.deps.authority = {
      fold: () => Promise.resolve(foldRun(L)),
      invoke: () => Promise.reject(new Error("recheck must not write an authority record")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    const id = tail(CRITICAL);

    // Viewers get the canonical permalink, AWS link, and ticket, with no POST forms or intent tokens.
    const viewerGet = await h.get(VIEWER, `/findings/${id}`);
    expect(viewerGet.status).toBe(200);
    expect(viewerGet.body).toContain(`https://console.wardensec.example.com/findings/${id}`);
    expect(viewerGet.body).toContain("data-aws-console-link>Open in the provider console</a>");
    const viewerMain = viewerGet.body.slice(viewerGet.body.indexOf("<main"), viewerGet.body.indexOf("</main>"));
    expect(viewerMain).not.toContain('name="intent"');
    expect(viewerMain).not.toContain('method="post"');

    // Operators/keepers see the "I fixed this" recheck form with CSRF intent on /findings/<id>.
    const canonicalGet = await h.get(ALICE, `/findings/${id}`);
    expect(canonicalGet.status).toBe(200);
    expect(canonicalGet.body).toContain(`https://console.wardensec.example.com/findings/${id}`);
    expect(canonicalGet.body).toContain("data-aws-console-link>Open in the provider console</a>");
    expect(canonicalGet.body).toContain(`action="/findings/${id}/recheck"`);

    // Extract the CSRF intent from the rendered re-check form (as a real browser submits it).
    const recheckFormMatch = /<form method="post" action="\/findings\/[^"]+\/recheck"[^>]*>([\s\S]*?)<\/form>/.exec(
      canonicalGet.body,
    );
    expect(recheckFormMatch).not.toBeNull();
    const intentMatch = /name="intent" value="([^"]+)"/.exec(recheckFormMatch?.[1] ?? "");
    expect(intentMatch?.[1]).toBeTruthy();

    // Operator submits "I fixed this" with valid CSRF intent.
    const posted = await h.post(ALICE, `/findings/${id}/recheck`, { intent: intentMatch?.[1] ?? "" });
    expect(posted.status).toBe(303);
    const path = posted.headers.location ?? "";
    expect(path.startsWith(`/findings/${id}?recheck=`)).toBe(true);
    expect(path).not.toContain(intentMatch?.[1]);
    const other = await consoleHarness([], { bucket: h.bucket, empty: true });
    other.deps.authority = h.deps.authority;
    for (const replica of [other, h]) {
      const reloaded = await replica.get(ALICE, path);
      expect(reloaded.body).not.toContain("data-query-ignored");
      expect(reloaded.status).toBe(200);
      expect(reloaded.body).toContain('data-recheck-queued="true"');
      expect(reloaded.body).toContain("Fix noted on this page");
      expect(reloaded.body).toContain("next scheduled full scan");
      expect(reloaded.body).toMatch(/data-recheck-queued="true"[\s\S]*?<a href="\/runs">Runs<\/a>/);
      expect(reloaded.body).not.toContain("Re-check queued");
      expect(reloaded.body).not.toContain("Closed by run");
      expect(reloaded.body).not.toContain(">fixed<");
      expect(reloaded.body).toMatch(/class="state st-(?:NEW|OPEN|PERSISTING|CHANGED|REOPENED)"/);
    }
    for (const [who, target] of [
      [ALICE, `/findings/${id}`],
      [BOB, path],
      [VIEWER, path],
      [ALICE, path.replace(id, tail(HIGH))],
      [ALICE, path.slice(0, -1) + (path.endsWith("a") ? "b" : "a")],
      [ALICE, `${path}&${path.split("?")[1]}`],
      [ALICE, `/findings/${id}?recheck=invalid`],
    ] as const) {
      const page = await h.get(who, target);
      expect(page.status).toBe(200);
      expect(page.body).not.toContain("data-recheck-queued");
      expect(page.body).not.toContain("data-recheck-open");
    }
    const current = await h.state.getDashboardCurrent();
    if (!current) throw new Error("missing board");
    const run = {
      ...current.input.run,
      finished: new Date(Date.parse(current.input.run.finished) + 60_000).toISOString(),
    };
    await seedBoard(h.state, [CRITICAL], { run }, h.bucket);
    expect((await other.get(ALICE, path)).body).toContain("data-recheck-open");
    await seedBoard(h.state, [{ ...CRITICAL, state: "RESOLVED", resolved_at: run.finished }], { run }, h.bucket);
    const closed = await other.get(ALICE, path);
    expect(closed.body).toContain("data-recheck-closed");
    expect(closed.body).not.toContain("data-recheck-queued");
  });
});

describe("how sure Warden is, on the finding's header", () => {
  it("tags a confirmed finding and a provider's alert apart, each with its reason", () => {
    const fid = dashFid(0);
    const own = renderFinding(input(fid)).body;
    expect(own).toMatch(/<p class="muted" data-basis="(?:confirmed|inferred)">How sure: (?:Confirmed|Inferred)\. /);
    const base = input(fid);
    const type = "Recon:IAMUser/MaliciousIPCaller.Custom";
    const passed = {
      ...base.finding,
      rule_id: "V-019",
      title: `${PASS_THROUGH[0]?.title} · ${type} (${fid.slice(-8)})`,
    };
    const page = renderFinding({ ...base, finding: passed }).body;
    expect(page).toContain(
      '<p class="muted" data-basis="provider">How sure: Provider claim. Another service&#39;s alert, graded by that service&#39;s score. Warden has not confirmed it.</p>',
    );
  });
});
