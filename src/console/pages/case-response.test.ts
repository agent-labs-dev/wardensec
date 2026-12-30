import { describe, expect, it, vi } from "vitest";
import { parseCanonical } from "../../authority/kernel/canon.js";
import { readCasePlanAsk } from "../../defend/contain.js";
import { targetWords } from "../../defend/plan-words.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { statePrefix } from "../../model/manifest.js";
import { escHtml } from "../../render/dashboard.js";
import { fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { estate as defendEstate, foldNow, K1 } from "../../testing/defend-authority.js";
import { planSeal } from "../../verifier/plan/challenge.js";
import type { Step } from "../../verifier/plan/records.js";
import { indexEntryOf, seedCaseIndex } from "../__fixtures__/case-index.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { type Actor, type Case, type Evidence, type LiveSnapshot, type PlanView, say } from "../model/cases.js";
import { planAskFormId, planKeys } from "../routes/defend.js";
import { boxWhy } from "../words/blocks.js";
import { createdResourceOffer, linkedOffered, responseSection } from "./case-response.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The response panel shows the plan's words verbatim, every step with its exact target, tranche,
// dry run, time box and undo, its live state, "Review the plan" as its one primary action, and the linked actors each
// with a tick box whose ask puts them, held, into the body the keeper signs.

const HOSTILE = '<img src=x onerror="alert(1)">';

async function snap(seconds = 200): Promise<{ s: LiveSnapshot; c: Case; plan: PlanView; nowMs: number }> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  const s = await sc.snapshot();
  const c = s.cases[0] as Case;
  const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id) as PlanView;
  return { s, c, plan, nowMs: wall };
}

function withLinked(c: Case): Case {
  const base = c.actors[0] as Actor;
  const linked: Actor[] = [
    { ...base, actor_id: "a/near1", entry: "linked", value: { estate: "near-role" }, what: "IAM role" },
    { ...base, actor_id: "a/near2", entry: "linked", value: { estate: HOSTILE }, what: "IAM role" },
  ];
  return { ...c, actors: [...c.actors, ...linked] };
}

const intent = (f: string) => `intent-for:${f}`;

describe("the response section", () => {
  it("shows the plan's preview words verbatim and in order", async () => {
    const { s, c, plan, nowMs } = await snap();
    const html = responseSection(s, c, nowMs, { intent });
    let at = -1;
    for (const line of plan.plan.preview) {
      const i = html.indexOf(`<li>${escHtml(line)}</li>`, at + 1);
      expect(i, line).toBeGreaterThan(at);
      at = i;
    }
  });

  it("shows every step with its exact target, tranche, dry run, time box, undo and live state", async () => {
    const { s, c, plan, nowMs } = await snap();
    const first = plan.plan.steps[0];
    if (first === undefined) throw new Error("no step");
    const live: LiveSnapshot = {
      ...s,
      plans: s.plans.map((p) =>
        p.plan_id !== plan.plan_id
          ? p
          : {
              ...p,
              execution: {
                ...p.execution,
                state: "running",
                signed_at: "2026-10-19T14:03:00Z",
                signed_by: "Alice",
                steps: [{ n: 1, status: "done", started_at: null, finished_at: null, result: null, evidence: [] }],
              },
            },
      ),
    };
    const html = responseSection(live, c, nowMs, { intent });
    for (const st of plan.plan.steps) {
      const t = st.target;
      expect(html, `step ${st.n}`).toContain(escHtml(t.cloud === "aws" ? String(t.arn) : String(t.cluster_arn)));
      expect(html).toContain(escHtml(targetWords(t)));
      expect(html).toContain(`Undo: ${escHtml(st.undo.preview)}`);
    }
    expect(html).toContain("runs when you sign");
    if (plan.plan.steps.some((x) => x.tranche === "held")) expect(html).toContain(">waits for one more check</span>");
    // An install with one approver has no second one: the page names none.
    expect(html).not.toMatch(/second approver/i);
    expect(html).toContain("Tested: ");
    expect(html).toMatch(/Lasts [0-9]+ (h|min)/);
    expect(html).toContain(`data-k="${plan.plan_id}-1" data-s="done"`);
    expect(html).toContain(`data-k="${plan.plan_id}-2" data-s="pending"`);
    expect(html).toContain("Signed ");
    // Signed: nothing more to sign.
    expect(html).not.toContain("Sign the response");
  });

  it("titles a step with the plain words, and leaves the exact words it signs as they are", async () => {
    const { s, c, plan, nowMs } = await snap();
    const first = plan.plan.steps[0] as Step;
    const fenced = { ...first, act: "aws.iam.user.fence" } as Step;
    const shown = { ...plan, plan: { ...plan.plan, steps: [fenced, ...plan.plan.steps.slice(1)] } };
    const html = responseSection(
      { ...s, plans: s.plans.map((p) => (p.plan_id === plan.plan_id ? shown : p)) },
      c,
      nowMs,
      {
        intent,
      },
    );
    const steps = html.slice(
      html.indexOf('<ol class="steps"'),
      html.indexOf("</ol>", html.indexOf('<ol class="steps"')),
    );
    expect(steps).toContain("<b data-signed>Cut off user sessions</b>");
    expect(steps).not.toMatch(/Fence (user|role) sessions/);
    for (const line of plan.plan.preview) expect(html).toContain(`<li>${escHtml(line)}</li>`);
  });

  it("has one primary action, Review and sign, to the signer's hand-off, and links the plan to review", async () => {
    const { s, c, plan, nowMs } = await snap();
    const html = responseSection(s, c, nowMs, { intent });
    expect(html.match(/class="button primary"/g)).toHaveLength(1);
    expect(html).toContain(`<a class="button primary" href="/defend/plans/${plan.plan_id}/sign">Review and sign</a>`);
    expect(html).toContain(`<a href="/defend/plans/${plan.plan_id}">Review the plan</a>`);
    // The check words are the signer's to show; the case does not repeat the sign block.
    expect(html).not.toContain(planSeal(plan.plan_sha256).words.join(" "));
    expect(html).not.toContain("Sign the response");
    const viewer = responseSection(s, c, nowMs);
    expect(viewer).not.toContain("button primary");
    expect(viewer).not.toContain("<form");
    expect(viewer).toContain("An approver signs the response.");
    // Expired unsigned: nothing old is offered.
    const late = responseSection(s, c, Date.parse(plan.plan.expires_at) + 1000, { intent });
    expect(late).not.toContain("Review the plan");
    expect(late).toContain("expired unsigned");
  });

  it("names each part as a step of the response and says when the blocks end and why", async () => {
    const { s, c, plan, nowMs } = await snap();
    const html = responseSection(s, c, nowMs, { intent });
    expect(html).not.toMatch(/Part [12] of 2/i);
    expect(html).not.toContain("unless renewed");
    // Each step says how long it lasts; why is behind that step's own Why?.
    for (const st of plan.plan.steps) {
      const why = boxWhy(st.act);
      expect(html, `step ${st.n}`).toContain(
        `<summary>Why?</summary><p>${escHtml(`${why.charAt(0).toUpperCase()}${why.slice(1)}.`)}</p>`,
      );
    }
    expect(html).toMatch(/<li class="step-box">Lasts [0-9]+ (h|min)\.<details class="fold why">/);
  });

  it("offers each linked actor no step serves with its own tick box, attacker text escaped", async () => {
    const { s, c, plan, nowMs } = await snap();
    const cl = withLinked(c);
    expect(linkedOffered(cl, plan).map((a) => a.actor_id)).toEqual(["a/near1", "a/near2"]);
    const html = responseSection(s, cl, nowMs, { intent });
    expect(html).toContain("Linked by behavior, not included in the response");
    expect(html).toContain('<input type="checkbox" name="linked" value="a/near1">');
    expect(html).toContain('<input type="checkbox" name="linked" value="a/near2">');
    expect(html).toContain(`value="${escHtml(intent(planAskFormId(c.case_id)))}"`);
    expect(html).toContain(`name="case_sha256" value="${plan.plan.case_sha256}"`);
    expect(html).not.toContain(HOSTILE);
    expect(html).toContain("always wait for one more check");
    // An actor a step already serves is not offered again.
    const served = {
      ...plan,
      plan: {
        ...plan.plan,
        steps: plan.plan.steps.map((x, i) => (i === 0 ? { ...x, actor_ids: [...x.actor_ids, "a/near1" as const] } : x)),
      },
    };
    expect(linkedOffered(cl, served as PlanView).map((a) => a.actor_id)).toEqual(["a/near2"]);
    // A viewer sees them listed, with no tick box.
    const viewer = responseSection(s, cl, nowMs);
    expect(viewer).toContain("Linked by behavior, not included in the response");
    expect(viewer).not.toContain('type="checkbox"');
  });

  it("offers Plan the remainder after a failed step or a stop", async () => {
    const { s, c, plan, nowMs } = await snap();
    const failed: LiveSnapshot = {
      ...s,
      plans: s.plans.map((p) =>
        p.plan_id !== plan.plan_id
          ? p
          : { ...p, execution: { ...p.execution, state: "partly_failed", signed_at: "2026-10-19T14:03:00Z" } },
      ),
    };
    const html = responseSection(failed, c, nowMs, { intent });
    expect(html).toContain("Plan the remainder");
    expect(html).toContain(`name="remainder_of" value="${plan.plan_id}"`);
  });
});

describe("case page response routes: ticking the box files the standing-order ask", () => {
  it("draws the tick box on /c/:id for an operator and its post files the ticked actor in the plan request", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const h = await consoleHarness();
    h.clock.now = new Date(wall);
    h.deps.live = {
      version: () => sc.version(),
      snapshot: async () => {
        const s = await sc.snapshot();
        return { ...s, cases: s.cases.map((c, i) => (i === 0 ? withLinked(c) : c)) };
      },
    };
    const { L } = defendEstate(false);
    h.deps.authority = {
      fold: () => Promise.resolve(foldNow(L)),
      invoke: () => Promise.reject(new Error("no notary here")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    } as typeof h.deps.authority;
    const s = await sc.snapshot();
    const c = s.cases[0] as Case;
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id) as PlanView;
    const page = await h.get(ALICE, `/c/${c.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain('<input type="checkbox" name="linked" value="a/near1">');
    expect(page.body).not.toContain(HOSTILE);
    const viewer = await h.get(VIEWER, `/c/${c.case_id}`);
    expect(viewer.body).not.toContain('type="checkbox" name="linked"');
    const res = await h.post(
      ALICE,
      "/defend/plan-request",
      { case_id: c.case_id, case_sha256: plan.plan.case_sha256, linked: "a/near1" },
      planAskFormId(c.case_id),
    );
    expect(res.status, res.body).toBe(303);
    const id = /\/defend\/plans\/([0-9A-Z]{26})$/.exec(String(res.headers.location))?.[1] ?? "";
    const bytes = await h.state.getBytes(`${statePrefix(h.state.scope)}/${planKeys.ask(id)}`);
    const p = parseCanonical(Buffer.from(bytes ?? new Uint8Array()).toString("utf8"));
    const ask = readCasePlanAsk(p.ok ? p.value : null);
    expect(ask?.linked).toEqual(["a/near1"]);
    expect(ask?.case_id).toBe(c.case_id);
  });
});

it("shows the consequence and cited creator, then submits only the case version and the chosen creation record", async () => {
  const { s, c, nowMs } = await snap();
  const maker = c.actors.find((actor) => actor.kind === "principal" && actor.entry === "lineage");
  if (maker === undefined) throw new Error("expected a case creator");
  const event_id = "12f24594-5231-4df8-bd62-c83903a56990";
  const record: Evidence = {
    id: `ev/t-${event_id}`,
    source: "cloudtrail",
    at: c.updated_at,
    account: maker.account,
    region: "us-east-1",
    name: "CreateRole",
    event_id,
    says: say`CloudTrail recorded CreateRole.`,
    fields: [
      { field: "roleName", value: { estate: "created-role" } },
      { field: "userIdentity", value: maker.value },
    ],
    actor_ids: [maker.actor_id],
  };
  const version = "e".repeat(64);
  const shown: Case = {
    ...c,
    evidence: [...c.evidence, record],
    evidence_review: { digest: "a".repeat(43), count: c.evidence.length + 1 },
    response: {
      ...c.response,
      contain_plan_id: null,
      secure_plan_id: null,
      state: "nothing_to_suggest",
      scan: { mode: "defend", at: s.at },
    },
  };
  let live = { ...s, version: `${RUN_ID}.code`, plans: [], cases: [shown] };
  const h = await consoleHarness();
  h.clock.now = new Date(nowMs);
  h.deps.live = { version: async () => live.version, snapshot: async () => live };
  const { L } = defendEstate(false);
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  } as typeof h.deps.authority;
  await seedCaseIndex(h.state, [indexEntryOf(shown, version)], RUN_ID, s.at);
  const url = `/c/${shown.case_id}`;
  const page = await h.get(ALICE, url);
  expect(page.status).toBe(200);
  expect(page.body).toContain("Resources created in this case");
  expect(page.body).toContain("created-role");
  expect(page.body).toContain(`href="#ev-t-${event_id}"`);
  const consequence = page.body.indexOf("Attaches a deny-all policy to this role");
  expect(consequence).toBeGreaterThanOrEqual(0);
  expect(consequence).toBeLessThan(page.body.indexOf("Creation record for support"));
  const viewerPage = await h.get(VIEWER, url);
  expect(viewerPage.body).not.toContain('name="creation_event"');
  expect(viewerPage.body).toContain("created-role");
  const userRecord: Evidence = {
    ...record,
    id: "ev/t-22f24594-5231-4df8-bd62-c83903a56990",
    name: "CreateUser",
    event_id: "22f24594-5231-4df8-bd62-c83903a56990",
    says: say`CloudTrail recorded CreateUser.`,
    fields: [
      { field: "outcome", value: { estate: "succeeded" } },
      { field: "userName", value: { estate: "created-user" } },
      { field: "userIdentity", value: maker.value },
    ],
  };
  expect(createdResourceOffer({ ...shown, evidence: [...c.evidence, userRecord] }, version, null)).toContain(
    "created-user",
  );
  const form = fillPostForm(page.body, "/defend/plan-request", {});
  expect(form).toMatchObject({ creation_event: event_id, case_id: shown.case_id, case_sha256: version });
  const sent = await h.post(ALICE, "/defend/plan-request", form);
  expect(sent.status, sent.body).toBe(303);
  const id = String(sent.headers.location).split("/").at(-1) ?? "";
  const bytes = await h.state.getBytes(`${statePrefix(h.state.scope)}/${planKeys.ask(id)}`);
  const p = parseCanonical(Buffer.from(bytes ?? new Uint8Array()).toString("utf8"));
  expect(readCasePlanAsk(p.ok ? p.value : null)).toMatchObject({
    kind: "defend.case_resource_request",
    case_sha256: version,
    linked: [],
    resource: { event_id },
  });
  live = { ...live, cases: [{ ...shown, evidence: shown.evidence.filter((row) => row.event_id !== event_id) }] };
  expect((await h.get(ALICE, url)).body).not.toContain('name="creation_event"');
  const stale = await h.post(ALICE, "/defend/plan-request", form);
  expect(stale.status).toBe(409);
  expect(stale.body).toContain("The current case does not offer this creation record");
});
