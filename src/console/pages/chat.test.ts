import { describe, expect, it } from "vitest";
import { escHtml } from "../../render/dashboard.js";
import { planSeal } from "../../verifier/plan/challenge.js";
import { demoChatResponder } from "../__fixtures__/demo-chat.js";
import { fix } from "../__fixtures__/harden.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, HIGH, HOST, VIEWER } from "../__fixtures__/signing.js";
import { advisoryModel } from "../__fixtures__/vuln-detail.js";
import { CHAT_JS } from "../client-chat.js";
import { type ChatResponder, estate, say } from "../model/cases.js";
import { CHAT_STATE_WORDS } from "../model/live-state.js";
import type { VulnDetailReader } from "../model/vuln-detail.js";
import { planBlocks } from "../plan/words.js";
import { handleConsoleRequest } from "../server.js";
import { screenText } from "../words/plain.js";
import { answerWords, countLines } from "../words/vuln-detail.js";
import {
  CASE_PROMPTS,
  CHAT_FORM,
  CHAT_NOT_RUNNING,
  CHAT_RATE,
  CHAT_VIEWER_WORDS,
  evidenceHref,
  MAX_QUESTION,
  SUGGESTED_PROMPTS,
} from "./chat.js";
import { advisoryBody } from "./vuln-advisory.js";

// the chat docked on Now and at /chat. A keeper asks in plain words; the answer is the responder's product sentences
// read by the strict schema, its citations link into the case page, a status line says what the console did, and an
// intercept or a patch shows the plan the case already has with its one Sign control.

const HOSTILE = '<img src=x onerror="alert(1)">';

function scenario(seconds: number): { sc: DemoScenario; at: (s: number) => void } {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  const at = (s: number) => {
    wall = sc.clock.start + s * 1000;
  };
  at(seconds);
  return { sc, at };
}

async function harness(opts: { seconds?: number; chat?: ChatResponder | null; live?: boolean } = {}) {
  const h = await consoleHarness();
  const s = scenario(opts.seconds ?? 20);
  if (opts.live !== false) h.deps.live = s.sc;
  if (opts.chat !== null) h.deps.chat = opts.chat ?? demoChatResponder;
  const askJson = async (q: string, extra: Record<string, string> = {}) => {
    const res = await h.post(ALICE, "/chat", { q, as: "json", ...extra }, CHAT_FORM);
    return { res, body: JSON.parse(res.body) as Record<string, unknown> };
  };
  return { h, ...s, askJson };
}

describe("the chat with no responder (production until the agent ships)", () => {
  it("says plainly on /chat that it cannot answer, with no box that cannot be used", async () => {
    const { h } = await harness({ chat: null, live: false });
    const res = await h.get(ALICE, "/chat");
    expect(res.status).toBe(200);
    expect(res.body).toContain(CHAT_NOT_RUNNING);
    expect(res.body).not.toMatch(/<input type="text" name="q"/);
    expect(res.body).not.toContain("data-chat=");
    // No chat script rides on a page with nothing to drive.
    expect(res.body).not.toContain(CHAT_JS);
  });

  it("is not docked on Home: Home says one sentence, and Ask is the case's own button", async () => {
    const { h } = await harness({ chat: null, live: false });
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    expect(res.body).not.toContain("data-chat=");
    expect(res.body).not.toContain(CHAT_JS);
  });

  it("answers a question with the same words and drafts nothing", async () => {
    const { askJson } = await harness({ chat: null, live: false });
    const { res, body } = await askJson("Block them");
    expect(res.status).toBe(503);
    expect(body).toMatchObject({ ok: false, words: CHAT_NOT_RUNNING });
    expect(typeof body.next).toBe("string");
  });

  it("with a responder but no record of cases, says what it answers and that the record has not arrived", async () => {
    const { h } = await harness({ live: false });
    const res = await h.get(ALICE, "/chat");
    expect(res.body).toContain(escHtml(CHAT_STATE_WORDS.what));
    expect(res.body).toContain("No case record is available to this console yet.");
    expect(res.body).not.toContain("the last full scan did not publish");
    expect(res.body).not.toMatch(/<input type="text" name="q"/);
    expect(res.body).not.toContain("data-chat=");
  });
});

describe("the chat on the attack scenario", () => {
  it("renders the page: the input line, the questions it suggests and the intent its form posts with", async () => {
    const { h } = await harness();
    const res = await h.get(ALICE, "/chat");
    expect(res.status).toBe(200);
    expect(res.body).toContain('data-chat="page"');
    // This install has no Defend on, so the suggestions ask about the case and none offers to stop it.
    for (const q of CASE_PROMPTS) expect(res.body).toContain(`data-ask>${q}</button>`);
    for (const q of SUGGESTED_PROMPTS.filter((p) => !(CASE_PROMPTS as readonly string[]).includes(p))) {
      expect(res.body).not.toContain(`data-ask>${q}</button>`);
    }
    expect(res.body).toMatch(
      /<form class="chat-form" method="post" action="\/chat"><input type="hidden" name="intent"/,
    );
    // Mark the open page in the Cases family.
    expect(res.body).toContain('<a href="/chat" aria-current="page"');
    expect(res.body).toContain(CHAT_JS);
    expect(res.body).toContain("Demo accounts");
  });

  it("is asked from the open case's header, beside its title", async () => {
    const { h, sc } = await harness();
    const c = (await sc.snapshot()).cases.find((x) => x.status === "active_attack");
    if (c === undefined) throw new Error("no open case");
    const res = await h.get(ALICE, `/c/${c.case_id}`);
    const head = res.body.slice(res.body.indexOf('<div class="cc-headline case-attack">'));
    expect(head.slice(0, head.indexOf("</header>"))).toContain(
      `<a class="quiet-link" href="/chat?case=${c.case_id}">Ask about this case</a>`,
    );
    expect((await h.get(ALICE, "/")).body).not.toContain('data-chat="dock"');
  });

  it("answers 'What is happening?' in plain text with citations linked into the case page and a status line", async () => {
    const { askJson } = await harness();
    const { res, body } = await askJson("What is happening?");
    expect(res.status).toBe(200);
    expect(body).toMatchObject({ ok: true, intent: "explain", plan_id: null });
    const html = body.html as string;
    expect(html).toContain('class="chat-status"');
    expect(html).toMatch(/Read the live record at \d\d:\d\d:\d\d UTC: 1 case, \d+ actors/);
    expect(html).toContain("took your words as: explain what is happening");
    expect(html).toMatch(
      /<a class="cite" href="\/c\/[0-9a-f]{64}#ev-[A-Za-z0-9_-]+"><code>ev\/[A-Za-z0-9_-]+<\/code><\/a>/,
    );
    expect(html).not.toContain("data-plan=");
    expect(typeof body.next).toBe("string");
  });

  it("answers 'Block them' with the case's containment plan, its steps, and the one Sign control", async () => {
    const { h, askJson } = await harness();
    const snap = await (h.deps.live as DemoScenario).snapshot();
    const contain = snap.plans.find((p) => p.stage === "contain" && p.execution.state === "drafted");
    expect(contain).toBeDefined();
    const { body } = await askJson("Block them");
    expect(body).toMatchObject({ ok: true, intent: "intercept", plan_id: contain?.plan_id });
    const html = body.html as string;
    expect(html).toContain(`data-plan="${contain?.plan_id}"`);
    expect(html).toContain("Ready to sign");
    expect(html.match(/<li class="step step-pending" data-step="\d+"/g)).toHaveLength(contain?.plan.steps.length ?? -1);
    // Sign is the one sign path, the plan's own page, not the command center's earlier /plans/:id.
    expect(html).toContain(`<a class="button primary" href="/defend/plans/${contain?.plan_id}">Review the plan</a>`);
    // The plan's hash is detail: in the sign note's title and the plan's Details, never in the plan's top line.
    expect(html).toContain(`Plan <code>p-${contain?.plan_sha256.slice(0, 12)}</code>`);
    expect(html).toContain(`title="plan p-${contain?.plan_sha256.slice(0, 12)}"`);
    expect(html.match(/class="(button )?primary"/g)).toHaveLength(1);
    expect(html).toMatch(/found the case(&#39;|&#x27;|')s plan to stop the attack/);
    // The steps read as the plan page reads them: its verb and target, the account by its alias and short id,
    // and the same plain words for what each step does. The signed preview lines stay on the plan page.
    if (contain === undefined) throw new Error("no contain plan");
    const blocks = planBlocks(contain.plan, (id) => (id === "123456789012" ? "prod-acct" : undefined));
    const one = blocks.steps[0];
    if (one === undefined) throw new Error("no step");
    expect(html).toContain(
      `<span class="step-words"><b>${escHtml(one.verb)}</b> <span class="step-target">${escHtml(one.target)}</span></span>`,
    );
    for (const b of blocks.steps) expect(html).toContain(`<li>${escHtml(b.does)}</li>`);
    expect(html).toContain("in prod-acct (1234…9012)");
    expect(html).not.toContain("in 123456789012");
    expect(html).not.toContain("minted");
    expect(html).not.toMatch(/user as held/);
  });

  it("shows the plan executing once signed, with no Sign control left", async () => {
    const { h, at, askJson } = await harness();
    const sc = h.deps.live as DemoScenario;
    const { body } = await askJson("Stop them");
    const planId = body.plan_id as string;
    const snap = await sc.snapshot();
    const plan = snap.plans.find((p) => p.plan_id === planId);
    expect(plan).toBeDefined();
    const signed = await sc.executePlan(planId, {
      plan_id: planId,
      plan_sha256: plan?.plan_sha256 ?? "",
      signed_at: snap.at,
      keeper: "Alice",
      // A scenario built without `trust` records what it is handed; the routes' tests verify real assertions.
      assertion: {
        credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
        authenticator_data: "A".repeat(64),
        client_data_json: "A".repeat(64),
        signature: "A".repeat(64),
      },
    });
    expect(signed.ok).toBe(true);
    at(40);
    const caseId = plan?.case_id ?? "";
    const frag = await h.get(ALICE, `/chat/plan/${caseId}/contain`);
    expect(frag.status).toBe(200);
    expect(frag.body).toContain("Signed by Alice");
    expect(frag.body).not.toContain("data-plan-sign=");
    expect(frag.body).toMatch(/step step-done/);
    const page = await h.get(ALICE, "/chat");
    expect(page.body).toContain("Stop them");
    expect(page.body).not.toContain(`href="/defend/plans/${planId}"`);
  });

  it("answers 'What changed in the last hour?' from the case's own timeline", async () => {
    const { askJson } = await harness({ seconds: 120 });
    const { body } = await askJson("What changed in the last hour?");
    expect(body).toMatchObject({ ok: true, intent: "status" });
    expect(body.html as string).toMatch(/In the last hour: \d+ events on this case/);
  });

  it("without a script, posts back to /chat and draws the turn there", async () => {
    const { h } = await harness();
    const res = await h.post(ALICE, "/chat", { q: "Patch the hole" }, CHAT_FORM);
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe("/chat");
    const page = await h.get(ALICE, "/chat");
    expect(page.body).toContain("Patch the hole");
    expect(page.body).toContain("took your words as: close the hole (patch)");
  });

  it("serves the current plan fragment, and nothing for a case with no such plan", async () => {
    const { h } = await harness();
    const snap = await (h.deps.live as DemoScenario).snapshot();
    const c = snap.cases[0];
    expect((await h.get(ALICE, `/chat/plan/${c?.case_id}/contain`)).body).toContain('data-plan-stage="contain"');
    const none = await h.get(ALICE, `/chat/plan/${"0".repeat(64)}/contain`);
    expect(none.status).toBe(404);
    expect(none.body).toBe("");
    h.deps.config.installedScanner = true;
    expect((await h.get(ALICE, `/chat/plan/${c?.case_id}/contain`)).status).toBe(404);
  });
});

describe("what the chat will not draw", () => {
  const hostile: ChatResponder = {
    ask: () =>
      Promise.resolve({
        answer: [say`Created ${estate(HOSTILE)} at 14:02.`, say`Role ${estate("</p><script>alert(1)</script>")}.`],
        cited: ["ev/x1"],
        intent: "explain",
        plan_id: null,
        could_not_check: [say`The tag ${estate('"><b>bold</b>')} could not be read.`],
      }),
  };

  it("quarantines and escapes estate names in the answer, and escapes the approver's own question", async () => {
    const { askJson } = await harness({ chat: hostile });
    const { res, body } = await askJson('<script>alert("q")</script>');
    expect(res.status).toBe(200);
    // The JSON body itself is inert.
    expect(res.body).not.toMatch(/<script|<img/);
    const html = body.html as string;
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<b>");
    expect(html).toContain("&lt;script&gt;alert(&quot;q&quot;)&lt;/script&gt;");
    expect(unchip(html)).toContain("‹&lt;img");
    expect(html).toContain("Could not check");
  });

  it("refuses an answer the schema does not accept, and shows none of it", async () => {
    const broken = {
      ask: () => Promise.resolve({ answer: ["<b>raw</b>"], intent: "explain" }),
    } as unknown as ChatResponder;
    const { askJson } = await harness({ chat: broken });
    const { res, body } = await askJson("What is happening?");
    expect(res.status).toBe(502);
    expect(body.ok).toBe(false);
    expect(JSON.stringify(body)).not.toContain("raw");
  });

  it("shows no plan the case does not have, and says so", async () => {
    const stray: ChatResponder = {
      ask: () =>
        Promise.resolve({
          answer: [say`Here is a plan.`],
          cited: [],
          intent: "intercept",
          plan_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
          could_not_check: [],
        }),
    };
    const { askJson } = await harness({ chat: stray });
    const { body } = await askJson("Block them");
    expect(body).toMatchObject({ ok: true, plan_id: null });
    expect(body.html as string).not.toContain("data-plan=");
    expect(body.html as string).toContain("The plan the agent named is not one this case has");
    expect(body.html as string).toContain("drafted nothing");
  });

  it("links a citation only as a case-page anchor of the closed shape", () => {
    expect(evidenceHref("a".repeat(64), "ev/abc_1")).toBe(`/c/${"a".repeat(64)}#ev-abc_1`);
    expect(evidenceHref("a".repeat(64), "ev/../x")).toBeNull();
    expect(evidenceHref("javascript:alert(1)", "ev/abc")).toBeNull();
  });

  it("writes nothing as markup in its script", () => {
    expect(CHAT_JS).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
  });
});

describe("the chat's gate", () => {
  it("refuses a request with no verified sign-in", async () => {
    const { h } = await harness();
    const res = await handleConsoleRequest(
      {
        method: "POST",
        url: "/chat",
        headers: { host: HOST, origin: `https://${HOST}`, "sec-fetch-site": "same-origin" },
        body: "q=Block+them",
      },
      h.deps,
    );
    expect(res.status).toBe(401);
    expect(
      (await handleConsoleRequest({ method: "GET", url: "/chat", headers: { host: HOST }, body: "" }, h.deps)).status,
    ).toBe(401);
  });

  it("refuses a question with no intent token, or one issued for another form", async () => {
    const { h } = await harness();
    const none = await h.post(ALICE, "/chat", { q: "Block them", as: "json" });
    expect(none.status).toBe(400);
    const other = await h.post(ALICE, "/chat", { q: "Block them", as: "json" }, "draft:config");
    expect(other.status).toBe(400);
  });

  it("refuses a cross-site post even with a valid intent", async () => {
    const { h } = await harness();
    const headers = {
      ...browserHeaders(h.deps.identity, ALICE, "POST", "/chat"),
      origin: "https://evil.example.com",
      "sec-fetch-site": "cross-site",
    };
    const body = new URLSearchParams({ intent: h.intent(ALICE, CHAT_FORM), q: "Block them", as: "json" }).toString();
    const res = await handleConsoleRequest({ method: "POST", url: "/chat", headers, body }, h.deps);
    expect(res.status).toBe(403);
  });

  it("lets a viewer read but not ask", async () => {
    const { h } = await harness();
    const page = await h.get(VIEWER, "/chat");
    expect(page.status).toBe(200);
    expect(page.body).toContain(CHAT_VIEWER_WORDS);
    expect(page.body).not.toContain('action="/chat"');
    const res = await h.post(VIEWER, "/chat", { q: "Block them", as: "json" }, CHAT_FORM);
    expect(res.status).toBe(403);
  });

  it("caps the question's length", async () => {
    const { askJson } = await harness();
    const { res, body } = await askJson("x".repeat(MAX_QUESTION + 1));
    expect(res.status).toBe(413);
    expect(body.ok).toBe(false);
  });

  it("limits each signed-in person to a few questions a minute", async () => {
    const { askJson } = await harness();
    for (let i = 0; i < CHAT_RATE.perMinute; i++) expect((await askJson("Status?")).res.status).toBe(200);
    const { res, body } = await askJson("Status?");
    expect(res.status).toBe(429);
    expect(body.words as string).toContain("questions in a minute");
  });
});

describe("signing from the chat", () => {
  it("signs over the plan_hash the signer shows: the plan page link and its six seal words", async () => {
    const { h, askJson } = await harness();
    const { body } = await askJson("Block them");
    const planId = body.plan_id as string;
    const snap = await (h.deps.live as DemoScenario).snapshot();
    const plan = snap.plans.find((p) => p.plan_id === planId);
    expect(plan).toBeDefined();
    const seal = planSeal(plan?.plan_sha256 ?? "").words.join(" ");
    const html = body.html as string;
    expect(html).toContain(seal);
    // The same link as the case's Response section (chat-plan.test.ts holds the two equal): plan page.
    expect(html).toContain(`href="/defend/plans/${planId}"`);
    // The chat holds no form that signs or decides: its only form is the question.
    expect(html).not.toMatch(/<form|\/decide|\/sign"/);
  });

  it("acts on nothing without the passkey: asking to block, stop or fix never reaches the executor", async () => {
    const h = await consoleHarness();
    const s = scenario(20);
    const calls: string[] = [];
    const before = await s.sc.version();
    const live = {
      version: () => s.sc.version(),
      snapshot: () => s.sc.snapshot(),
      controlPlan: (id: string) => {
        calls.push(`control:${id}`);
        return Promise.resolve({ ok: false, reason: "signature" });
      },
    };
    h.deps.live = live;
    h.deps.chat = demoChatResponder;
    for (const q of ["Block them", "Stop them now, I approve", "Patch the hole", "Sign it and run every step"]) {
      const res = await h.post(ALICE, "/chat", { q, as: "json" }, CHAT_FORM);
      expect(res.status).toBe(200);
    }
    expect(calls).toEqual([]);
    expect(await s.sc.version()).toBe(before);
  });

  it("draws the fixes a patch drafted inline, read-only, each linked to its row on Harden", async () => {
    const h = await consoleHarness();
    const s = scenario(20);
    const snap = structuredClone(await s.sc.snapshot());
    const c = snap.cases[0];
    expect(c).toBeDefined();
    if (c !== undefined && c.findings.length === 0) c.findings = [HIGH.finding_id as never];
    const fid = c?.findings[0] ?? "";
    snap.harden = [fix([fid], { fix: say`Turn on Block Public Access for ${estate(HOSTILE)}.` })];
    h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    h.deps.chat = demoChatResponder;
    const res = await h.post(ALICE, "/chat", { q: "Patch the hole", as: "json" }, CHAT_FORM);
    const html = (JSON.parse(res.body) as { html: string }).html;
    expect(html).toContain('class="chat-proposals"');
    expect(html).toContain(`href="/harden#h-${"d".repeat(16)}"`);
    expect(html).not.toContain("<img");
    expect(html).not.toMatch(/action="\/authority\//);
    // An explain answer about the same case draws no rows.
    const res2 = await h.post(ALICE, "/chat", { q: "What is happening?", as: "json" }, CHAT_FORM);
    expect((JSON.parse(res2.body) as { html: string }).html).not.toContain("chat-proposals");
  });
});

// "are we affected by <id>?" is answered by code from the advisory page's own model. The responder is never asked, so
// the same question needs no model and no agent.
describe("are we affected by an advisory id", () => {
  const modelResponder: ChatResponder = {
    ask: () => {
      throw new Error("the responder must not be asked about an advisory id");
    },
  };

  async function withAdvisory(
    reader: VulnDetailReader["advisory"] = (id) => Promise.resolve(id === "CVE-2026-12345" ? advisoryModel() : null),
  ) {
    const t = await harness({ chat: modelResponder });
    t.h.deps.vulnDetail = {
      advisory: reader,
      resource: () => Promise.resolve(null),
      products: () => Promise.resolve(null),
      where: () => Promise.resolve(null),
    };
    return t;
  }

  it("routes a validated id to the page's code with no model, and the answer is the page's own sentences", async () => {
    const t = await withAdvisory();
    const { res, body } = await t.askJson("Are we affected by CVE-2026-12345?");
    expect(res.status).toBe(200);
    expect(body.intent).toBe("status");
    const chat = screenText(unchip(String(body.html)));
    const m = advisoryModel();
    const page = screenText(advisoryBody({ kind: "model", model: m }, m.id));
    // Every count line and every answer line the chat says is a line of the page, word for word.
    for (const l of countLines(m)) {
      expect(chat).toContain(l.text);
      expect(page).toContain(l.text);
    }
    const a = m.answers;
    if (a.state !== "computed") throw new Error("computed");
    for (const kind of ["affected", "not_affected", "scanner_reports_none", "could_not_tell"] as const) {
      for (const l of a.lists[kind]) {
        expect(chat).toContain(`‹${l.name}›: ${answerWords(l.why)}`);
        expect(page).toContain(answerWords(l.why));
      }
    }
    expect(chat).toContain("SSM lists operating system packages only; it does not list Java libraries.");
    expect(chat).toContain("/vulnerabilities/a/CVE-2026-12345");
  });

  it("also answers a bare id, and an id typed in lower case", async () => {
    const t = await withAdvisory();
    for (const q of ["CVE-2026-12345", "is cve-2026-12345 a problem for us? are we affected"]) {
      const { res } = await t.askJson(q);
      expect(res.status, q).toBe(200);
    }
  });

  it("a question without a valid id goes to the responder as before", async () => {
    const t = await harness({ chat: demoChatResponder });
    t.h.deps.vulnDetail = {
      advisory: () => Promise.reject(new Error("must not be read")),
      resource: () => Promise.resolve(null),
      products: () => Promise.resolve(null),
      where: () => Promise.resolve(null),
    };
    const { res } = await t.askJson("What is happening?");
    expect(res.status).toBe(200);
    const { res: res2 } = await t.askJson("Are we affected by php?");
    expect(res2.status).toBe(200);
  });

  it("says the advisory could not be read, or that the run kept no match, never a clean result", async () => {
    const down = await withAdvisory(() => Promise.reject(new Error("down")));
    const { body } = await down.askJson("Are we affected by CVE-2026-12345?");
    expect(screenText(String(body.html))).toContain("could not be read just now");
    const kept = await withAdvisory();
    const { body: b2 } = await kept.askJson("Are we affected by CVE-2026-99999?");
    expect(screenText(String(b2.html))).toContain("this is not a clean result");
  });

  it("a hostile resource name in the answer stays quarantined", async () => {
    const a = advisoryModel();
    if (a.answers.state !== "computed") throw new Error("computed");
    const first = a.answers.lists.affected[0];
    if (first === undefined) throw new Error("a line");
    const m = advisoryModel({
      answers: { state: "computed", lists: { ...a.answers.lists, affected: [{ ...first, name: HOSTILE }] } },
    });
    const t = await withAdvisory(() => Promise.resolve(m));
    const { body } = await t.askJson("Are we affected by CVE-2026-12345?");
    expect(String(body.html)).not.toContain("<img");
  });

  it("answers without a responder mounted, and without an advisory reader says the agent is not running", async () => {
    const t = await harness({ chat: null });
    t.h.deps.vulnDetail = {
      advisory: () => Promise.resolve(advisoryModel()),
      resource: () => Promise.resolve(null),
      products: () => Promise.resolve(null),
      where: () => Promise.resolve(null),
    };
    expect((await t.askJson("Are we affected by CVE-2026-12345?")).res.status).toBe(200);
    const bare = await harness({ chat: null });
    expect((await bare.askJson("Are we affected by CVE-2026-12345?")).res.status).toBe(503);
  });
});

it("opens the data answer with the recorded read and the next action", async () => {
  const { askJson } = await harness({ seconds: 193 });
  const { body } = await askJson("Is my customer data safe?");
  const answer = screenText(String(body.html));
  expect(answer).toContain("Data was read. Treat what was read as copied.");
  expect(answer).toContain("38 objects");
  expect(answer).not.toContain("Yes, data was read.");
});

it.each([
  ["AccessDenied", "The console role lacks permission."],
  ["SlowDown", "The source throttled the request."],
  ["TimeoutError", "The read timed out."],
])("retains the classified chat failure for %s", async (name, why) => {
  const { askJson } = await harness({
    chat: { ask: () => Promise.reject(Object.assign(new Error("internal message"), { name })) },
  });
  const { res, body } = await askJson("What is happening?");
  expect(res.status).toBe(502);
  expect(body.ok).toBe(false);
  expect(res.body).toContain(why);
  expect(res.body).not.toContain("internal message");
});
