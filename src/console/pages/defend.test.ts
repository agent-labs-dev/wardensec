import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { LicenseStatus } from "../../authority/kernel/licstate.js";
import { escHtml } from "../../render/dashboard.js";
import { ACCOUNT, DAY, Ledger, newKey } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1 } from "../../testing/defend-authority.js";
import { testLicense } from "../../testing/license-keys.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, type Harness } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { PLAN_CSS } from "../css-plan.js";
import { DEFEND_ACCESS_URL, DEFEND_DEMO_URL } from "../defend-access.js";
import { UNREAD_WORDS } from "../live-read.js";
import type { Case, PlanView } from "../model/cases.js";
import { drillFormId, planAskFormId, signFormId } from "../routes/defend.js";
import { DEFEND_ACCESS_WORDS as AW } from "../words/defend-access.js";
import { SOLO_DEFEND_APPROVAL } from "./__fixtures__/console.js";
import { responseSection } from "./case-response.js";
import { type DefendStatus, defendStateStepsCard, renderDefendStatus } from "./defend.js";
import { defendSection } from "./settings/defend.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Defend ships in every release, unlocked only by a Defend licence. Without one the console shows what Defend does,
// links the recorded demo and the deployment form without an identifier, and lists the
// plans Defend would have prepared; a plan is shown to read and can never be signed, drafted as an act, or reach the
// verifier.

const LICENSE_ID = "00000000-0000-4000-8000-000000000001";
const OFF: DefendStatus = {
  on: false,
  approval: SOLO_DEFEND_APPROVAL,
  paused: null,
  tick_ms: null,
  probed: false,
  live: [],
  pending: [],
  pending_complete: true,
  budget: null,
};

it("leads with open case coverage and holds back new standing orders during an attack", () => {
  const id = "f".repeat(64);
  const status = {
    ...OFF,
    on: true,
    cases: { open: 3, waiting: 1, attacks: 2, firstAttack: id },
  };
  const orders = { in_force: 1, can_issue: true };
  const now = Date.parse("2026-10-19T14:00:00Z");
  const html = renderDefendStatus({ ...status, tick_ms: now }, now, String, true, orders);
  expect(html).toContain("1 signed standing order in force. Protection is limited to the scope signed for each order.");
  expect(html).toContain("Of 3 open cases, 1 has a response plan waiting for signature.");
  expect(html).toContain(`href="/c/${id}#response">Open the case`);
  expect(html).not.toContain("New standing order");
  expect(renderDefendStatus({ ...status, tick_ms: now }, now, String, true, { ...orders, rehearsing: 1 })).toContain(
    "1 signed standing order in force, 1 still in rehearsal.",
  );

  const silent = renderDefendStatus(status, now, String, true, orders);
  expect(silent).toContain("The signed standing orders in force could not be verified.");
  expect(silent).not.toContain("Protection is limited to the scope signed for each order.");
  expect(silent).toContain('data-tile-state="silent"');
});

/** Every link the page sends a visitor to the site with. */
function siteLinks(html: string): URL[] {
  return [...html.matchAll(/href="(https:\/\/wardensec\.ai\/[^"]*)"/g)].map(
    (m) => new URL((m[1] ?? "").replace(/&amp;/g, "&")),
  );
}

describe("the deployment link", () => {
  it("offers a Defend licence and recorded demo without sending an install identifier", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      license: testLicense({ hub: ACCOUNT, issued: L.t - DAY, expires: L.t + 300 * DAY }),
    });
    const html = defendSection(foldNow(L), L.t);
    expect(html).toContain("Defend prepares a plan to contain an attack");
    expect(html).toContain("A person must sign a plan or standing order");
    expect(html).toContain(`href="${DEFEND_DEMO_URL}"`);
    const links = siteLinks(html);
    expect(links).toHaveLength(1);
    const [u] = links;
    expect(`${u?.origin}${u?.pathname}`).toBe(DEFEND_ACCESS_URL);
    expect(u?.search).toBe("");
    expect(html).toContain(">Get a Defend license</a>");
    expect(html).toContain(">View the recorded demo</a>");
    expect(html).toContain("new deployment form");
    expect(html).toContain("without sending your license ID");
    expect(html).not.toContain(LICENSE_ID);
    expect(u?.href).not.toContain(ACCOUNT);
    // No Turn on control is offered without a Defend licence.
    expect(html).not.toContain('action="/authority/defend.enable/draft"');
  });
});

describe("/defend without a Defend licence", () => {
  it("says what Defend does, links the demo and the request, and lists the plans it would have prepared", () => {
    const caseId = "c".repeat(64);
    const html = renderDefendStatus(OFF, 0, (a) => a, false, null, {
      previews: [{ plan_id: "P1", case_id: caseId, title_html: "Contain ‹ci-role›", steps: 3 }],
    });
    expect(html).toContain("data-defend-locked");
    expect(html).toContain("Defend prepares a plan to contain an attack");
    expect(html).toContain("A person must sign a plan or standing order");
    expect(html).toContain(`href="${DEFEND_DEMO_URL}"`);
    expect(html).toContain(`href="${DEFEND_ACCESS_URL}"`);
    expect(html).toContain("These plans are previews");
    expect(html).toContain(`href="/c/${caseId}#response"`);
    expect(html).toContain("3 steps");
    // Nothing on the page signs, drafts or asks: no form, no plan page, no signer.
    expect(html).not.toContain("<form");
    expect(html).not.toContain("/defend/plans/");
    expect(html).not.toMatch(/\bSign\b/);
  });

  it("keeps read failures visible and omits empty plans and duplicate lock states", () => {
    const unread = renderDefendStatus(OFF, 0, (a) => a, false, null, { previews: null });
    expect(unread).toContain(escHtml(UNREAD_WORDS));
    const none = renderDefendStatus(OFF, 0, (a) => a, false, null, { previews: [] });
    expect(none).not.toContain(escHtml(AW.no_previews));
    expect(none).not.toContain("data-defend-canonical-state");
    expect(none).not.toContain("Defend licence");
    expect(none).not.toContain(AW.previews_title);
    expect(none).toContain(`href="${DEFEND_ACCESS_URL}"`);
  });

  it("is what GET /defend serves on an install with no Defend licence", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness([]);
    authority(h, foldNow(L));
    const page = await h.get(ALICE, "/defend");
    expect(page.status).toBe(200);
    expect(page.body).toContain("data-defend-locked");
    expect(page.body).not.toContain(escHtml(AW.no_previews));
  });
});

function authority(h: Harness, state: FoldState): void {
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  } as Harness["deps"]["authority"];
  h.deps.license = () => Promise.resolve({ status: state.license, now: { early: 0, late: 0 } });
}

/** The demo's case and plan, a console over them, and a fold whose licence does not include Defend. */
async function lapsed() {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const h = await consoleHarness();
  const sc = new DemoScenario("attack", {
    wall: () => wall,
    trust: async () => ({
      operators: await h.deps.store.operators(),
      rpId: h.deps.config.config.console.signing_hostname ?? "",
      instanceId: h.deps.config.config.instance_id,
    }),
  });
  wall = sc.clock.start + 200_000;
  h.clock.now = new Date(wall);
  const execute = vi.fn(sc.executePlan.bind(sc));
  h.deps.live = { version: () => sc.version(), snapshot: () => sc.snapshot() };
  // Defend was turned on under a Defend licence that has since lapsed: Defend stays on, new work is locked.
  const { L } = estate(true);
  const state = foldNow(L, 301 * DAY);
  expect(state.license.state).toBe("expired");
  expect(state.defend.on).not.toBeNull();
  authority(h, state);
  const s = await sc.snapshot();
  const c = s.cases[0] as Case;
  const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id) as PlanView;
  return { h, sc, c, plan, execute, state };
}

describe("a plan without a Defend licence is shown to read, never signed, drafted or asked for", () => {
  it("replaces Sign with Unlock Defend to run this plan on the case page, and offers no ask", async () => {
    const { h, c } = await lapsed();
    const page = await h.get(ALICE, `/c/${c.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(escHtml(AW.unlock));
    expect(page.body).toContain(escHtml(AW.unlock_note));
    expect(page.body).toContain(`href="${DEFEND_ACCESS_URL}"`);
    expect(page.body).not.toMatch(/href="https:\/\/sign\.[^"]*#/);
    expect(page.body).not.toContain("Sign the response");
    expect(page.body).not.toContain('action="/defend/plan-request"');
  });

  it("the read-only response section says the same, with no signer, plan page or ask", async () => {
    const { c, sc } = await lapsed();
    const s = await sc.snapshot();
    const html = responseSection(s, c, Date.parse(s.at), {
      intent: (f) => `intent:${f}`,
      locked: { license_id: LICENSE_ID },
    });
    expect(html).toContain(escHtml(AW.unlock));
    expect(html).not.toContain("/defend/plans/");
    expect(html).not.toContain("<form");
  });

  // the v1 decide route is gone; the one sign path, /defend/plans/:id/sign, refuses a lapsed licence itself
  // (routes/defend-plan.test.ts). Nothing here reaches the executor.
  it("refuses the signer's reply: the executor is never handed the plan", async () => {
    const { h, plan, execute } = await lapsed();
    const sig = h.alice.sign(plan.plan_sha256);
    const res = await h.post(ALICE, `/plans/${plan.plan_id}/decide`, {
      plan_sha256: plan.plan_sha256,
      sig_credential_id: sig.credential_id,
      sig_authenticator_data: sig.authenticator_data,
      sig_client_data_json: sig.client_data_json,
      sig_signature: sig.signature,
    });
    expect(res.status).toBe(404);
    expect(execute).not.toHaveBeenCalled();
  });

  it("refuses to ask the verifier for a plan, or to draft or drill an act, writing nothing", async () => {
    const { h, c, plan } = await lapsed();
    // Every write the console's state store takes, watched: none may happen.
    const store = h.state as unknown as Record<string, unknown>;
    const writes = Object.getOwnPropertyNames(Object.getPrototypeOf(h.state) ?? {})
      .concat(Object.keys(store))
      .filter((k) => /^(put|write|delete)/.test(k) && typeof store[k] === "function")
      .map((k) => vi.spyOn(store as Record<string, () => unknown>, k));
    expect(writes.length).toBeGreaterThan(0);
    const ask = await h.post(
      ALICE,
      "/defend/plan-request",
      { case_id: c.case_id, case_sha256: plan.plan.case_sha256 },
      planAskFormId(c.case_id),
    );
    expect(ask.status).toBe(403);
    expect(ask.body).toContain(escHtml(AW.refused));
    expect(ask.headers.location).toBeUndefined();
    const planId = "01JABCDEFGHJKMNPQRSTVWXYZ0";
    for (const path of [`/defend/p/${planId}/sign`, `/defend/p/${planId}/drill`]) {
      const res = await h.post(ALICE, path, {}, path.endsWith("sign") ? signFormId(planId) : drillFormId(planId));
      expect(res.status, path).toBe(403);
    }
    for (const w of writes) expect(w).not.toHaveBeenCalled();
  });
});

describe("the licence the lock reads", () => {
  it("locks on a watch licence, an expired one and none; a Defend licence unlocks", () => {
    const off = (status: LicenseStatus) =>
      defendSection({ ...foldNow(estate(true).L), license: status } as FoldState, 0);
    expect(off({ state: "valid", features: ["watch"] })).toContain("Get a Defend license");
    expect(off({ state: "expired", features: ["watch", "defend"] })).toContain("Get a Defend license");
    expect(off({ state: "unlicensed" })).toContain("Get a Defend license");
    expect(off({ state: "valid", features: ["watch", "defend"] })).not.toContain("Get a Defend license");
  });
});

// Defend's own page lists what needs a person: the plans drafted and not signed come first, each with
// its case, its steps, the time to sign by and a Review and sign button to its one sign path. Keepers read by name.
describe("Defend's page: Waiting, the daily limit and the practice runs", () => {
  const NOW = Date.parse("2026-09-12T10:01:00Z");
  const PLAN_ID = "01M2AGYYWRYNK4HB1551MR1JR4";
  const ON: DefendStatus = { ...OFF, on: true, probed: true, budget: { cap: 24, used: 0 } };
  const waiting = {
    plan_id: PLAN_ID,
    case_id: "c".repeat(64),
    headline_html: "A leaked CI key is being used to break in.",
    steps: 8,
    sign_by_ms: NOW + 14 * 60_000,
  };

  it("keeps plan links read-only for viewers, including live redraws", () => {
    const html = renderDefendStatus({ ...ON, plans: [waiting] }, NOW, (a) => a, true, null, null, "", false);
    expect(html).toContain(`<a class="button secondary" href="/defend/plans/${PLAN_ID}">View plan</a>`);
    expect(html).toContain("data-view-only");
    expect(html).not.toContain("Review and sign");
  });

  it("shows one activation command when Defend was chosen at setup", () => {
    const html = renderDefendStatus({ ...OFF, chosen: true }, NOW, (a) => a);
    expect(html).toContain("data-defend-activation");
    expect(html.match(/>warden defend on<\/code>/g)).toHaveLength(1);
    expect(html).toContain("Verify license");
  });

  it("lists each unsigned plan first, with its case, steps, sign-by time and a Review and sign button", () => {
    const html = renderDefendStatus({ ...ON, plans: [waiting] }, NOW, (a) => a);
    expect(html).toContain(`<a href="/c/${"c".repeat(64)}#response">A leaked CI key is being used to break in.</a>`);
    expect(html).toContain("Response plan, 8 steps. Sign by 10:15 UTC,");
    expect(html).toContain(">14 min left</time>.");
    expect(html).toContain(`<a class="button primary" href="/defend/plans/${PLAN_ID}">Review and sign</a>`);
    expect(html.indexOf('id="waiting"')).toBeLessThan(html.indexOf("<h2>In force</h2>"));
    expect(html).toContain("data-waiting-none hidden");
    expect(html).toContain(`data-waiting-plans data-k="${PLAN_ID}"`);
  });

  it("draws a signed plan's live steps as one row with its case, and counts them as steps, beside the plans' own limit", () => {
    const plan = {
      plan_id: PLAN_ID,
      case_id: "c".repeat(64),
      headline_html: "A leaked CI key is being used to break in.",
    };
    const steps = Array.from({ length: 8 }, (_, n) => ({
      act12: "abcdefabcdef",
      action: "aws.iam.user.quarantine",
      cls: "critical",
      state: "in_force" as const,
      expires_ms: NOW + (59 + n) * 60_000,
      plan,
    }));
    const html = renderDefendStatus(
      { ...ON, plans: [], live: steps, plans_today: { cap: 200, used: 1 } },
      NOW,
      (a) => a,
    );
    expect(html).not.toContain("Nothing Defend did is in force now.");
    expect(html).toContain(`<a href="/defend/plans/${PLAN_ID}"><b>Response plan: 8 steps in force</b></a>`);
    expect(html).toContain(`<a href="/c/${"c".repeat(64)}#response">A leaked CI key is being used to break in.</a>`);
    // Each step ends at its own time box: the row names the first to end and the last, in UTC, no date when
    // it is today; a plan step never links to an act page.
    const at = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
    expect(html).toContain(
      `The first step ends by itself in 59 minutes, at ${at(NOW + 59 * 60_000)}; the last at ${at(NOW + 66 * 60_000)}`,
    );
    expect(html).not.toMatch(/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/);
    expect(html).not.toContain("/defend/a/abcdefabcdef");
    expect(html).toContain("8 steps in force.");
    expect(html).toContain("Response plans signed today: 1 of 200.");
    expect(html).toContain("Blocks an approver starts by hand: 24 of 24 left today.");
  });

  it("says plainly when nothing waits, and keeps the list for the live script to fill", () => {
    const html = renderDefendStatus({ ...ON, plans: [] }, NOW, (a) => a);
    expect(html).toContain("Nothing is waiting for a signature.");
    expect(html).not.toContain("data-waiting-none hidden");
    expect(html).toContain('data-waiting-plans data-k="" hidden');
  });

  it("has a page head, not a card around a box, and the self-check, daily-limit and practice-run words (W26)", () => {
    const html = renderDefendStatus(
      {
        ...ON,
        probed: false,
        plans: [],
        drills: {
          path: "mail",
          rows: [
            { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V1", drilled: null },
            { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V2", drilled: null },
            { keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3", drilled: null },
          ],
          you: "k_01HZX3J8K9M2N4P6Q8R0S1T2V1",
          complete: true,
          names: { k_01HZX3J8K9M2N4P6Q8R0S1T2V2: "Bob" },
        },
      },
      NOW,
      (a) => a,
    );
    expect(html.startsWith('<header class="page-head defend-head"><h1>Defend</h1>')).toBe(true);
    expect(html).toContain(escHtml("On. Defend's self-check has not reported this hour."));
    expect(html).toContain("Blocks an approver starts by hand: 24 of 24 left today.");
    expect(html).toContain(
      "Practice run: each approver signs one practice plan using the four words from the Warden email. It is checked like a real signature, skips the waiting period and changes nothing.",
    );
    // The page's glossary defines the approver; the page repeats no definition.
    expect(html).not.toContain("a person whose passkey approves changes");
    expect(html).toContain("<li>You: not yet.</li>");
    expect(html).toContain("<li>Bob: not yet.</li>");
    expect(html).toContain("<li>An approver: not yet.</li>");
    expect(html).not.toMatch(/\bk_[0-9A-Z]{26}\b/);
  });
});

describe("Defend's live Waiting script", () => {
  it("writes text only, checks both ids before a link, keeps the live record's clock, and parses", async () => {
    const { WAITING_JS } = await import("../client-plan.js");
    expect(WAITING_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/);
    expect(WAITING_JS).toContain("ULID.test(p.plan_id)");
    expect(WAITING_JS).toContain("/^[0-9a-f]{64}$/.test(p.case_id)");
    expect(WAITING_JS).toContain("skew = at - Date.now()");
    expect(() => new Function(WAITING_JS)).not.toThrow();
  });

  it("renders approval requirements on /defend and keeps the state word in Settings even when deployment read fails", () => {
    const html = renderDefendStatus(OFF, Date.parse("2026-10-19T14:00:00Z"), String, true, null);
    expect(html).toContain("data-defend-approval-needs");
    expect(html).toContain("passkey");
    expect(html).toContain("four words");
    expect(html).toContain("15-minute countdown");
    expect(html).toContain("1 approver");

    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      license: testLicense({ hub: ACCOUNT, features: ["defend"], issued: L.t - DAY, expires: L.t + 300 * DAY }),
    });
    const settingsHtml = defendSection(foldNow(L), L.t, null, {
      kind: "read_failed",
      state: "read_failed",
      at: L.t,
      source: "defendDeployment",
      readAt: new Date(L.t).toISOString(),
      words: "Status unread (denied at 12 Sep 2026, 10:00 UTC).",
    });
    expect(settingsHtml).toContain("Defend is off.");
    expect(settingsHtml).not.toContain("Could not verify");
  });

  it("L6: puts Open the case on its own line and does not repeat Ready beside Working", () => {
    const nowMs = Date.parse("2026-12-07T12:00:00Z");
    const html = renderDefendStatus(
      {
        on: true,
        approval: SOLO_DEFEND_APPROVAL,
        chosen: false,
        paused: null,
        probed: true,
        tick_ms: nowMs,
        first_due_ms: null,
        live: [],
        pending: [],
        pending_complete: true,
        plans: [],
        budget: null,
        cases: { open: 1, waiting: 1, attacks: 1, firstAttack: "a".repeat(64) },
      } as never,
      nowMs,
      (a: string) => a,
      true,
      { in_force: 1, rehearsing: 0 } as never,
      null,
      '<section data-verdict="working">Working</section>',
    );
    expect(html).toContain('class="defend-open-case"');
    expect(html).toContain('<span class="muted">1 attack in progress.</span> <a href=');
    expect(PLAN_CSS).toMatch(
      /\.defend-head \.defend-open-case\{[^}]*display:flex;flex-wrap:wrap;[^}]*gap:var\(--s-2\)/,
    );
    expect(html).toContain(`href="/c/${"a".repeat(64)}#response">Open the case</a>`);
    expect(html).not.toContain("Ready (standing orders off)");
    const steps = defendStateStepsCard("licensed_not_deployed");
    expect(steps).toContain("data-defend-canonical-state");
    expect(steps).toContain("confirmation instructions");
    expect(steps).not.toMatch(/email|four words/i);
  });
});
