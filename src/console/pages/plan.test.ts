import { describe, expect, it, vi } from "vitest";
import { estate as defendEstate, foldNow, K1 } from "../../testing/defend-authority.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario, FIRST_SIGN_WINDOW_S, PLAN_READY_S } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { PLAN_JS } from "../client-plan.js";
import { PLAN_CSS } from "../css-plan.js";
import { estate, type LiveSnapshot, type LiveSource, NOT_RUNNING_WORDS, say } from "../model/cases.js";
import { planBlocks } from "../plan/words.js";
import { stepGroups } from "./plan.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const SIGN = "https://sign.wardensec.example.com/sign#";

async function setup(opts: { seconds?: number; source?: "none" } = {}) {
  const h = await consoleHarness();
  let wall = Date.parse("2026-10-19T14:00:00Z");
  // The demo executor verifies every signature itself, as Defend's executor must (plan/check.ts).
  const sc = new DemoScenario("attack", {
    wall: () => wall,
    trust: async () => ({
      operators: await h.deps.store.operators(),
      rpId: h.deps.config.config.console.signing_hostname ?? "",
      instanceId: h.deps.config.config.instance_id,
    }),
  });
  const go = (seconds: number) => {
    wall = sc.clock.start + seconds * 1000;
  };
  go(opts.seconds ?? 20);
  if (opts.source !== "none") h.deps.live = sc;
  const snap = () => sc.snapshot();
  const contain = async () => {
    const p = (await snap()).plans.find((x) => x.stage === "contain");
    if (p === undefined) throw new Error("no containment plan");
    return p;
  };
  return { h, sc, go, snap, contain };
}

/** Signs the containment plan. A plan is signed only at /defend/plans/:id (routes/defend.test.ts); here the scenario
 * stands where the verifier picks up the filed `{plan, sigs}`.
 */
async function signContain(s: Awaited<ReturnType<typeof setup>>) {
  const p = await s.contain();
  expect(await s.sc.planFiled(p.plan_id, p.plan_sha256, ALICE)).toMatchObject({ ok: true });
  return p;
}

describe("the steps of a plan, grouped", () => {
  type Pair = Parameters<typeof stepGroups>[0][number];
  const step = (
    n: number,
    act: string,
    more: { facts?: object; outcome?: string; caveats?: string[]; held?: boolean },
  ) =>
    [
      {
        n,
        act,
        facts: more.facts ?? {},
        dry_run: { outcome: more.outcome ?? "would_succeed" },
        caveats: more.caveats ?? [],
      },
      { held: more.held ?? false },
    ] as unknown as Pair;
  const sizes = (steps: Pair[]) => stepGroups(steps).map((g) => g.map(([s]) => s.n));

  it("puts neighbours that do the same thing together and keeps the order they run in", () => {
    expect(
      sizes([step(1, "a", {}), step(2, "a", {}), step(3, "b", {}), step(4, "a", {}), step(5, "a", { held: true })]),
    ).toEqual([[1, 2], [3], [4], [5]]);
  });

  it("leaves a step that needs its own reading by itself: a near-identical name, a failing test, the last way in", () => {
    for (const own of [
      { facts: { look_alike_of: "ops" } },
      { outcome: "would_fail" },
      { caveats: ["last_admin_path"] },
    ]) {
      expect(sizes([step(1, "a", {}), step(2, "a", own), step(3, "a", {}), step(4, "a", {})])).toEqual([
        [1],
        [2],
        [3, 4],
      ]);
      expect(sizes([step(1, "a", own), step(2, "a", {})])).toEqual([[1], [2]]);
    }
  });
});

it("names confirmed stack absence on the case response", async () => {
  const { h, snap } = await setup();
  const snapshot = await snap();
  const c = snapshot.cases[0];
  if (c === undefined) throw new Error("missing fixture case");
  const board: LiveSnapshot = {
    ...snapshot,
    plans: [],
    cases: [
      {
        ...c,
        response: {
          state: "nothing_to_suggest",
          scan: { mode: "defend", at: snapshot.at },
          contain_plan_id: null,
          secure_plan_id: null,
          not_suggested: ["No response matched."],
        },
      },
    ],
  };
  h.deps.live = { snapshot: () => Promise.resolve(board), version: () => Promise.resolve(board.version) };
  const unread = await h.get(VIEWER, `/c/${c.case_id}`);
  expect(unread.status).toBe(200);
  expect(unread.body).toContain("Defend deployment could not be confirmed.");
  h.deps.defendDeployment = async () => ({
    stacks: "absent",
    at_ms: h.deps.clock().getTime(),
    record: null,
    since_ms: null,
  });
  const absent = await h.get(VIEWER, `/c/${c.case_id}`);
  expect(absent.body).toContain("Defend is not deployed.");
  expect(absent.body).not.toContain("No response plan was recorded for this scan.");

  const preparing = {
    ...board,
    cases: board.cases.map((row) => ({
      ...row,
      response: { ...row.response, state: "preparing" as const },
    })),
  };
  h.deps.live = { snapshot: () => Promise.resolve(preparing), version: () => Promise.resolve(preparing.version) };
  const pending = await h.get(VIEWER, `/c/${c.case_id}`);
  expect(pending.body).toContain("Defend is not deployed.");
  expect(pending.body).not.toContain("Defend is preparing a response plan.");
});

describe("GET /plans/:id", () => {
  it("says the agent is not running when no live source is wired, and offers nothing", async () => {
    const s = await setup({ source: "none" });
    const p = await s.contain();
    const res = await s.h.get(ALICE, `/plans/${p.plan_id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain(NOT_RUNNING_WORDS);
    expect(res.body).not.toContain(SIGN);
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toContain("<form");
  });

  it("draws the plan's words verbatim, every step with target, dry run, time box and undo, and one sign link", async () => {
    const s = await setup();
    const p = await s.contain();
    const res = await s.h.get(ALICE, `/plans/${p.plan_id}`);
    expect(res.status).toBe(200);
    for (const line of p.plan.preview) {
      expect(res.body).toContain(line.replaceAll("&", "&amp;").replaceAll("'", "&#39;").replaceAll('"', "&quot;"));
    }
    expect(res.body.match(/<li class="step"/g)).toHaveLength(p.plan.steps.length);
    // What each step costs, how its target was used and when it ends read inline; how it works, its dry run and its undo
    // call sit in the step's technical details.
    expect(res.body).toContain('<details class="step-more"><summary>Technical details</summary>');
    expect(res.body).not.toContain("What this step does");
    const shut = res.body.replace(/<details[\s\S]*?<\/details>/g, "");
    // Neighbours that do the same thing to different targets say its cost and its end once, above them.
    const groups = stepGroups(p.plan.steps.map((step) => [step, planBlocks(p.plan).steps[step.n - 1]] as never));
    const lines = (cls: string) => (shut.match(new RegExp(`<p class="${cls}"[^>]*>[^<]+`, "g")) ?? []).length;
    expect(lines("step-use use")).toBe(p.plan.steps.length);
    expect(lines("step-impact")).toBe(groups.length);
    expect(lines("step-meta")).toBeGreaterThanOrEqual(groups.length);
    expect(shut.match(/data-step-group/g) ?? []).toHaveLength(groups.filter((g) => g.length > 1).length);
    expect(shut).not.toContain('class="step-does"');
    expect(res.body.match(/<p class="step-does" data-signed>[^<]+<\/p>/g)).toHaveLength(p.plan.steps.length);
    // The card stands above the button that signs, and says who can still administer from what the plan records.
    expect(shut.match(/data-decision/g)).toHaveLength(1);
    expect(shut.indexOf("data-decision")).toBeLessThan(shut.indexOf('data-plan-field="sign"'));
    expect(shut).toContain('data-admin-row="not_confirmed"');
    expect(shut).not.toContain("independent way back");
    // The title says the stage, so no eyebrow says it again; the title is within the headline budget.
    expect(res.body).not.toContain(">Now: stop the attack</p>");
    const title = /<h1 class="plan-title">([^<]*)<\/h1>/.exec(res.body)?.[1] ?? "";
    expect(res.body).toContain('<div class="plan-tasks"><h2>You do these yourself');
    expect(title).toMatch(/^Stop the attack: \d+ steps\.$/);
    expect(title.split(/\s+/).length).toBeLessThanOrEqual(8);
    expect(res.body).not.toMatch(/Part [12] of 2/i);
    const held = p.plan.steps.filter((x) => x.tranche === "held").length;
    // With nothing held, the count is said once, in the sign box; with held steps the plan says which wait.
    if (held === 0) expect(res.body).not.toContain("steps start when you sign");
    expect(res.body).not.toContain("none wait");
    // The tour's anchors: the step list (with the tasks) and the check-word row beside the button.
    expect(res.body).toMatch(
      /<div class="plan-body" data-tour="plan">(?:<section class="step-group"|<ol class="steps")/,
    );
    expect(res.body).toMatch(
      /<div class="plan-sign" data-plan-field="sign" data-tour="words"><a class="button primary"/,
    );
    // The six check words as chips, beside the button.
    const chips = /<ol class="check-words"[^>]*>([\s\S]*?)<\/ol>/.exec(res.body)?.[1] ?? "";
    expect(chips.match(/<li class="mono">[a-z]+<\/li>/g)).toHaveLength(6);
    expect(res.body).toContain(
      "Sign only if your passkey page shows this plan id and these six words; it asks you to type the first two.",
    );
    expect(res.body).toMatch(
      /<p class="plan-seal-note">\d+ steps · one signature · <time data-countdown="[^"]+">\d+ min( \d+ s)? left<\/time> \(until [^)]+ UTC\)<\/p>/,
    );
    expect(res.body).not.toContain("One passkey signature runs all");
    // The step rows name no actor by its id; only the exact words, one disclosure away, carry what was signed.
    const rows = /<ol class="steps"[\s\S]*?<\/ol><\/div>/.exec(res.body)?.[0] ?? "";
    expect(rows).not.toMatch(/\ba\/[A-Za-z0-9_-]+/);
    expect(res.body).toContain("Tested: live re-read");
    expect(res.body).toContain("Lasts 4 h (its time box)");
    // Why it lasts that long is the console's own word; it stands with the box in the technical details.
    expect(res.body).toMatch(/<li>Lasts 4 h \(its time box\)\. [A-Z][^<]+\. <span data-step-field="undo-until">/);
    expect(res.body).toContain("Undo: Detaches Warden&#39;s deny policy and removes its tag.");
    expect(res.body).toContain("‹ci-deploy-bot›");
    expect(res.body.match(/class="button primary"/g)).toHaveLength(1);
    // the one sign link opens the plan's sign hand-off; the page hands nothing to the signer itself.
    expect(res.body).toContain(
      `<a class="button primary" href="/defend/plans/${p.plan_id}/sign">Sign with your passkey</a>`,
    );
    expect(res.body).not.toContain("Sign the response");
    expect(res.body).not.toContain(SIGN);
    // Severity carries its reason and its confidence.
    expect(res.body).toMatch(/<span class="sev sev-critical">Critical<\/span><span class="because">[^<]+/);
    expect(res.body).toContain(">High confidence</span>");
    // The live script rides under the page's nonce.
    expect(res.body).toMatch(
      /<script nonce="[^"]+">\(function \(\) \{\s+'use strict';\s+var doc = document;\s+var plans/,
    );
  });

  it("gives the case one primary action, Review and sign, to the hand-off, and links the plan", async () => {
    const s = await setup();
    const p = await s.contain();
    const { L } = defendEstate();
    const authority = foldNow(L);
    s.h.clock.now = new Date((await s.snap()).at);
    s.h.deps.authority = {
      fold: () => Promise.resolve(authority),
      invoke: () => Promise.reject(new Error("case rendering cannot write a decision")),
      keeperOf: ({ email }) => (email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    } as typeof s.h.deps.authority;
    const res = await s.h.get(ALICE, `/c/${p.case_id}`);
    expect(res.status).toBe(200);
    const panel = res.body.slice(
      res.body.indexOf('<section class="response" id="response"'),
      res.body.indexOf('data-part="lineage"'),
    );
    expect(panel).toContain(`<a class="button primary" href="/defend/plans/${p.plan_id}/sign">Review and sign</a>`);
    expect(panel).toContain(`<a href="/defend/plans/${p.plan_id}">Full plan</a>`);
    expect(panel.indexOf("Review and sign")).toBeLessThan(panel.indexOf('class="case-step-line"'));
    expect(res.body.indexOf('id="response"')).toBeLessThan(res.body.indexOf('id="lineage"'));
    expect(panel.match(/class="case-step-line"/g)).toHaveLength(p.plan.steps.length);
    expect(panel).toContain("Plan as signed (text)");
    expect(panel).toContain('<div class="plan-tasks"><h4>You do these yourself');
    expect(panel).not.toContain("ago by a/");
    expect(panel.match(/<pre data-signed>([\s\S]*?)<\/pre>/)?.[1]).not.toMatch(/ago by|a\/origin/);
    expect(panel).toMatch(
      /<p class="case-decision">Acts on [^<]+ in prod-acct \(1234…9012\)\. Everything undoes itself within \d+ h\.</,
    );
    expect(panel).not.toContain("Technical details");
    expect(panel.match(/class="button primary"/g)).toHaveLength(1);
    // The six check words live on the plan page and the signer, not repeated on the case.
    expect(panel).not.toContain('class="check-words"');
    expect(res.body).not.toContain("Sign the response");
    expect(res.body).not.toContain(">Now: stop the attack</p>");
    // The plan's state and the case-changed notice sit beside the button.
    const act = panel.slice(panel.indexOf('<div class="case-plan-act">'));
    const actEnd = act.indexOf('<div class="plan-body"');
    expect(act.indexOf("Review and sign")).toBeLessThan(actEnd);
    expect(act.indexOf('data-plan-field="state"')).toBeLessThan(actEnd);
    expect(act.indexOf('data-plan-field="gone"')).toBeLessThan(actEnd);
    // The follow sentence is part of what is signed: one sentence, directly under the steps.
    if (p.plan.follow !== null) {
      const follow = panel.indexOf('<p class="plan-follow">');
      expect(follow).toBeGreaterThan(panel.lastIndexOf('class="case-step-line"'));
      expect(panel.slice(follow, panel.indexOf('<details class="plan-words"', follow))).toMatch(
        /Follow until .* from .* access key/,
      );
      expect(panel.slice(panel.indexOf("</ol>", panel.lastIndexOf('class="case-step-line"')))).toMatch(
        /^<\/ol><p class="plan-follow"><span data-plan-field="follow"[^>]*>Follow until [^<]*<\/span><\/p><details class="plan-words"/,
      );
    }
    // Each warning a step carries is one muted line under that step, and none is folded away.
    for (const b of planBlocks(p.plan).steps) {
      const at = panel.indexOf(`data-k="${p.plan_id}-${b.n}"`);
      const step = panel.slice(at, panel.indexOf("</li>", at));
      expect(step.match(/<p class="step-note muted">/g) ?? [], `step ${b.n}`).toHaveLength(b.notes.length);
    }
    expect(panel).toContain("compare the full name before you sign.</p>");
    const fold = panel.slice(panel.indexOf('<details class="fold case-step-details"'));
    expect(fold.slice(0, fold.indexOf("</details>"))).not.toContain("step-note");
  });

  it("keeps hostile estate text inert in the title and a step's result", async () => {
    const s = await setup();
    const real = await s.snap();
    const hostile = "<img src=x onerror=alert(1)>\"'";
    const source: LiveSource = {
      version: () => Promise.resolve(real.version),
      snapshot: () => {
        const copy = structuredClone(real) as LiveSnapshot;
        const p = copy.plans[0];
        if (p === undefined) throw new Error("no plan");
        p.title = say`Contain ${estate(hostile)} now.`;
        const first = p.execution.steps[0];
        if (first !== undefined) first.result = say`Held ${estate(hostile)}.`;
        return Promise.resolve(copy);
      },
    };
    s.h.deps.live = source;
    const p = await s.contain();
    const res = await s.h.get(ALICE, `/plans/${p.plan_id}`);
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("<img");
    expect(res.body).not.toContain("onerror=alert(1)>");
    expect(unchip(res.body)).toContain("‹&lt;img");
  });

  it("offers a viewer no sign link and no control, and says who signs", async () => {
    const s = await setup();
    const p = await s.contain();
    const res = await s.h.get(VIEWER, `/plans/${p.plan_id}`);
    expect(res.status).toBe(200);
    expect(res.body).not.toContain(SIGN);
    expect(res.body).not.toContain('action="/plans/');
    expect(res.body).toContain("an operator signs the response");
  });

  it("M2: the current secure draft is not redirected to the completed containment, and the signed containment keeps its history", async () => {
    const s = await setup({ seconds: 20 });
    const contain = await signContain(s);
    s.go(205);
    const snap = await s.snap();
    const secure = snap.plans.find((x) => x.stage === "secure");
    if (secure === undefined) throw new Error("no secure plan at 205s");
    expect(secure.plan_id).not.toBe(contain.plan_id);
    const securePage = await s.h.get(ALICE, `/plans/${secure.plan_id}`);
    expect(securePage.status).toBe(200);
    expect(securePage.body).not.toContain("done=replaced");
    const containPage = await s.h.get(ALICE, `/plans/${contain.plan_id}`);
    expect(containPage.status).toBe(200);
    expect(containPage.body.toLowerCase()).toContain("open the fix");
  });

  it("sends a replaced draft to the plan that replaced it", async () => {
    const s = await setup({ seconds: 16 });
    const first = await s.contain();
    // Past the first draft's window: growth redrafts it once the draft has stood its minimum.
    s.go(PLAN_READY_S + FIRST_SIGN_WINDOW_S + 5);
    const now = await s.contain();
    expect(now.plan_id).not.toBe(first.plan_id);
    const res = await s.h.get(ALICE, `/plans/${first.plan_id}`);
    if (now.supersedes === first.plan_id) {
      expect(res.status).toBe(303);
      expect(res.headers.location).toBe(`/defend/plans/${now.plan_id}`);
    } else {
      expect(res.status).toBe(404);
    }
  });
});

describe("POST /plans/:id/decide is gone (one sign path)", () => {
  it("answers no signer reply: the route does not exist, and the plan stays a draft", async () => {
    const s = await setup();
    const p = await s.contain();
    const sig = s.h.alice.sign(p.plan_sha256);
    const fields = {
      plan_sha256: p.plan_sha256,
      sig_credential_id: sig.credential_id,
      sig_authenticator_data: sig.authenticator_data,
      sig_client_data_json: sig.client_data_json,
      sig_signature: sig.signature,
    };
    expect((await s.h.post(ALICE, `/plans/${p.plan_id}/decide`, fields)).status).toBe(404);
    expect((await s.h.get(ALICE, `/plans/${p.plan_id}/decide`)).status).toBe(404);
    expect((await s.contain()).execution.state).toBe("drafted");
  });

  // Review finding: the executor took a credential id on trust. The demo executor still re-verifies an assertion itself,
  // so a record whose assertion does not verify never starts a containment, whatever handed it over.
  it("has the demo executor refuse a record whose assertion does not verify", async () => {
    const s = await setup();
    const p = await s.contain();
    const snap = await s.snap();
    const forged = s.h.alice.sign("0".repeat(64));
    const out = await s.sc.executePlan(p.plan_id, {
      plan_id: p.plan_id,
      plan_sha256: p.plan_sha256,
      signed_at: snap.at,
      keeper: ALICE,
      assertion: forged,
    });
    expect(out).toEqual({ ok: false, reason: "signature" });
    // A real assertion by someone who is not the keeper named is refused too.
    const bobs = await s.sc.executePlan(p.plan_id, {
      plan_id: p.plan_id,
      plan_sha256: p.plan_sha256,
      signed_at: snap.at,
      keeper: ALICE,
      assertion: s.h.bob.sign(p.plan_sha256),
    });
    expect(bobs).toEqual({ ok: false, reason: "signature" });
    expect((await s.contain()).execution.state).toBe("drafted");
  });

  it("runs a filed signature's steps one by one, and a crafted ?done= claims nothing", async () => {
    const s = await setup();
    const p = await signContain(s);
    const after = await s.h.get(ALICE, `/plans/${p.plan_id}?done=signed`);
    expect(after.body).not.toContain("Signed. The steps run one by one below.");
    expect(after.body).not.toContain(SIGN);
    expect(after.body).not.toContain(`href="/defend/plans/${p.plan_id}"`);
    expect(after.body).toContain(`Signed by ${ALICE}`);
    s.go(20 + 3);
    let view = await s.contain();
    expect(view.execution.steps.map((x) => x.status)[0]).toBe("running");
    s.go(20 + 3 + 4 * p.plan.steps.length);
    view = await s.contain();
    expect(view.execution.steps.every((x) => x.status === "done")).toBe(true);
    // Filing twice does nothing twice.
    expect(await s.sc.planFiled(p.plan_id, p.plan_sha256, ALICE)).toEqual({ ok: false, reason: "already_signed" });
  });
});

describe("retired plan controls", () => {
  it("serves no draft or decision route and offers no legacy form, even with the scenario executor", async () => {
    const s = await setup();
    const p = await signContain(s);
    s.go(28);
    const before = await s.contain();
    const path = `/plans/${p.plan_id}`;
    for (const suffix of ["/control", "/control/decide"]) {
      expect((await s.h.post(ALICE, path + suffix, { kind: "stop_remaining" })).status).toBe(404);
      expect((await s.h.get(ALICE, path + suffix)).status).toBe(404);
    }
    const page = await s.h.get(ALICE, path + "?done=undone");
    expect(page.status).toBe(200);
    expect(page.body).not.toMatch(/\/control|data-stop|data-undo-for|Undone. The step/);
    expect(await s.contain()).toEqual(before);
  });
});

describe("the panel's stylesheet and script", () => {
  it("uses brand tokens only, red only for an attack, and no motion over 120ms", () => {
    const body = PLAN_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(body).not.toMatch(/#[0-9A-Fa-f]{3,8}\b|rgb\(|hsl\(/);
    expect(body).not.toMatch(/box-shadow|text-shadow|gradient\(|drop-shadow|backdrop-filter|filter:/);
    expect(body).not.toMatch(/\d+m?s\b/);
    const red = [...body.matchAll(/([^{}]+)\{[^}]*var\(--attack(?:-line)?\)[^}]*\}/g)].map((m) => m[1]?.trim());
    // The word in the band has the attack colour too, as on Home, so a second selector is red.
    expect(red).toEqual([".case-line.case-attack", ".case-line.case-attack .label"]);
  });

  it("writes text only: no markup, no eval, no navigation but to a checked console path", () => {
    expect(PLAN_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/);
    expect(PLAN_JS).toContain("ULID.test(next)");
    expect(() => new Function(PLAN_JS)).not.toThrow();
  });
});
