import { describe, expect, it, vi } from "vitest";
import { RunId } from "../../model/primitives.js";
import { INSTALLED_AI_UNAVAILABLE } from "../../model/scanner-words.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml } from "../../render/escape.js";
import { demoChatResponder } from "../__fixtures__/demo-chat.js";
import { demoInventory } from "../__fixtures__/demo-install.js";
import { rosterState } from "../__fixtures__/roster.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { advisoryModel } from "../__fixtures__/vuln-detail.js";
import { SignOutcomes } from "../authority/decide.js";
import { recordsChat } from "../code-chat.js";
import { money } from "../home/costs.js";
import type { ChatAnswer, ChatContext, ChatResponder, LiveSnapshot } from "../model/cases.js";
import { estate, quarantineShown, say } from "../model/cases.js";
import { caseName, caseRef } from "../pages/case-words.js";
import { CHAT_FORM, chatSessions } from "../pages/chat.js";
import { handleConsoleRequest } from "../server.js";
import { CODE_CHAT_DESCRIPTION, EXAMPLES } from "../words/code-chat.js";
import { isoSecondWords } from "../words/when.js";

// acceptance, the console's door: POST /api/chat goes through the console's whole POST gate and the same checks as the
// page's form, always answers JSON, hands the responder a ledger token for the keeper (never the raw identity key), and
// shows only what the strict answer schema admits.

async function harness(chat: ChatResponder, seconds = 20) {
  const h = await consoleHarness();
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  h.deps.live = sc;
  h.deps.chat = chat;
  return h;
}

describe("POST /api/chat", () => {
  it("offers install questions before the first case without claiming chat is blocked", async () => {
    const h = await consoleHarness();
    h.deps.recordsChat = recordsChat(h.deps);
    const res = await h.get(ALICE, "/chat");
    expect(res.body).toContain('data-chat="page"');
    expect(res.body).not.toContain("Nothing has been decided yet");
    expect(res.body).not.toContain("No case record is available");
  });
  it("gives an installed approver fixed questions without a model title or text box", async () => {
    const h = await harness(demoChatResponder);
    h.deps.config.installedScanner = true;
    h.deps.recordsChat = recordsChat(h.deps);
    for (const path of ["/chat", "/", "/settings", "/cases", "/findings", "/rules", "/install", "/agents"]) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      expect(page.body, path).toMatch(/<title>[^<]+ · Warden<\/title>/);
      // The activity tab waits for a lane. Settings still carries the operator's fix-brief instructions.
      expect(page.body, path).not.toMatch(/<a href="\/agents"[^>]*>Agents<\/a>/);
      if (path === "/settings") expect(page.body).toContain('href="/settings?tab=agents"');
      if (path === "/chat" || path === "/") {
        expect(page.body, path).toContain(`name="q" value="${path === "/" ? EXAMPLES.events : EXAMPLES.attacks}"`);
        expect(page.body, path).not.toMatch(/<input[^>]+name="q"/);
        expect(page.body, path).not.toContain("Ask Warden about your accounts");
      }
      if (path === "/chat") expect(page.body.split(escHtml(CODE_CHAT_DESCRIPTION))).toHaveLength(2);
    }
  });

  it("looks up IDs from the installed page without scripting", async () => {
    const f = await codeHarness("/chat");
    f.h.deps.config.installedScanner = true;
    const c = await f.h.post(ALICE, "/chat", { caseId: f.c.case_id.slice(0, 8) }, CHAT_FORM);
    expect(c.status).toBe(200);
    expect(c.body).toContain(`href="/c/${f.c.case_id}"`);
    const finding = await f.h.post(ALICE, "/chat", { findingId: f.finding.fid.slice(2) }, CHAT_FORM);
    expect(finding.status).toBe(200);
    expect(finding.body).toContain(escHtml(f.finding.fix ?? ""));
    expect((await f.h.post(ALICE, "/chat", { caseId: "bad" }, CHAT_FORM)).status).toBe(400);
  });

  it("dates a finding from an older check on both the finding and its Chat answer", async () => {
    const f = await codeHarness("/chat");
    f.h.deps.config.installedScanner = true;
    f.fromStore.mockResolvedValue({ ...f.board, findings: [] });
    const log = f.h.state.withProfile("log");
    const past = new Date(Date.parse(f.board.run.started) - 3_600_000).toISOString();
    vi.spyOn(log, "getDashboardCurrent").mockResolvedValue({
      etag: "older",
      input: { ...f.board, run: { ...f.board.run, started: past, finished: past }, findings: [f.finding] },
    });
    vi.spyOn(f.h.state, "withProfile").mockReturnValue(log);
    const answer = await f.h.post(ALICE, "/chat", { findingId: f.finding.fid }, CHAT_FORM);
    expect(answer.body).toContain("This finding comes from an earlier change check.");
    expect((await f.h.get(ALICE, `/${f.finding.fid}`)).body).toContain(
      "This finding comes from an earlier change check.",
    );
  });

  it("the fixed question names both suspected cases without promoting them", async () => {
    const f = await codeHarness("/chat");
    f.h.deps.config.installedScanner = true;
    const otherId = "d".repeat(64);
    const suspected = {
      ...f.c,
      status: "suspected" as const,
      severity: { ...f.c.severity, word: "critical" as const },
    };
    f.setLive({
      ...f.snapshot,
      cases: [suspected, { ...suspected, case_id: otherId, headline: say`Another suspected case` }],
    });
    const response = await f.ask(EXAMPLES.attacks);
    expect(response.status).toBe(200);
    expect(response.body).toContain("2 suspected cases, 2 critical");
    expect(response.body).toContain(`href="/c/${f.c.case_id}"`);
    expect(response.body).toContain(`href="/c/${otherId}"`);
    expect(response.body).not.toContain("outside what Chat answers");
  });

  it("uses records on an installed scanner and never falls back to a model responder", async () => {
    const model = vi.fn(demoChatResponder.ask);
    const h = await harness({ ask: model });
    h.deps.config.installedScanner = true;
    h.deps.recordsChat = recordsChat(h.deps);

    const page = await h.get(ALICE, "/chat");
    expect(page.body.split(escHtml(CODE_CHAT_DESCRIPTION))).toHaveLength(2);
    const live = await h.get(ALICE, "/live.json");
    expect(JSON.parse(live.body)).not.toHaveProperty("agent");
    const costs = await h.post(ALICE, "/api/chat", { q: "What does Warden cost to run?" }, CHAT_FORM);
    expect(costs.body).toContain(INSTALLED_AI_UNAVAILABLE);
    expect(costs.body).not.toContain("AI today");
    const install = await h.get(ALICE, "/install");
    expect(install.body).not.toContain("AI today");
    expect(install.body).not.toContain("agents' usage");
    expect((await h.post(VIEWER, "/api/chat", { q: "Help" }, CHAT_FORM)).status).toBe(403);
    const answer = await h.post(ALICE, "/api/chat", { q: "Help" }, CHAT_FORM);
    expect(answer.status).toBe(200);
    expect(JSON.parse(answer.body)).toMatchObject({ ok: true, plan_id: null });
    delete h.deps.recordsChat;
    expect((await h.post(ALICE, "/api/chat", { q: "Help" }, CHAT_FORM)).status).toBe(503);
    expect(model).not.toHaveBeenCalled();
  });

  it("answers JSON without the page's flag, with the cited records and a renewed intent", async () => {
    const h = await harness(demoChatResponder);
    const res = await h.post(ALICE, "/api/chat", { q: "What is happening?" }, CHAT_FORM);
    expect(res.status).toBe(200);
    const body = JSON.parse(res.body) as {
      ok: boolean;
      intent: string;
      plan_id: string | null;
      html: string;
      next: string;
    };
    expect(body).toMatchObject({ ok: true, intent: "explain", plan_id: null });
    expect(body.html).toMatch(/class="cite"/);
    expect(typeof body.next).toBe("string");
  });

  it("keeps the console's gate: an approver only, an intent token for the chat form, a question of 1000 characters", async () => {
    const h = await harness(demoChatResponder);
    expect((await h.post(VIEWER, "/api/chat", { q: "Block them" }, CHAT_FORM)).status).toBe(403);
    expect((await h.post(ALICE, "/api/chat", { q: "Block them" })).status).toBe(400);
    expect((await h.post(ALICE, "/api/chat", { q: "Block them" }, "draft:config")).status).toBe(400);
    expect((await h.post(ALICE, "/api/chat", { q: "x".repeat(1001) }, CHAT_FORM)).status).toBe(413);
  });

  it("hands the responder a ledger token for the approver, not the identity key", async () => {
    const seen: ChatContext[] = [];
    const h = await harness({
      ask: (_q, ctx) => {
        seen.push(ctx);
        return Promise.resolve({
          answer: [say`Nothing more is claimed.`],
          cited: [],
          intent: "explain",
          plan_id: null,
          could_not_check: [],
        } satisfies ChatAnswer);
      },
    });
    await h.post(ALICE, "/api/chat", { q: "hello" }, CHAT_FORM);
    expect(seen[0]?.keeper).toMatch(/^k:[0-9a-f]{32}$/);
    expect(seen[0]?.keeper).not.toContain(ALICE.toString());
  });

  it("refuses an answer that is not the strict shape, and a plan the case does not hold", async () => {
    const bad = await harness({ ask: () => Promise.resolve({ answer: ["x"] } as never) });
    const res = await bad.post(ALICE, "/api/chat", { q: "hello" }, CHAT_FORM);
    expect(res.status).toBe(502);
    expect(JSON.parse(res.body)).toMatchObject({ ok: false });
    const externalSource = await harness(demoChatResponder);
    delete externalSource.deps.chat;
    externalSource.deps.recordsChat = async () => ({
      answer: [say`A record.`],
      records: [["//example.invalid/record"]],
      cited: [],
      intent: "explain",
      plan_id: null,
      could_not_check: [],
    });
    expect((await externalSource.post(ALICE, "/api/chat", { q: "hello" }, CHAT_FORM)).status).toBe(502);
    const stray = await harness({
      ask: () =>
        Promise.resolve({
          answer: [say`Here it is.`],
          cited: [],
          intent: "intercept",
          plan_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
          could_not_check: [],
        }),
    });
    const ok = JSON.parse((await stray.post(ALICE, "/api/chat", { q: "block them" }, CHAT_FORM)).body) as {
      plan_id: string | null;
      html: string;
    };
    expect(ok.plan_id).toBeNull();
    expect(ok.html).not.toContain("data-plan=");
  });
});

async function codeHarness(path: string) {
  const h = await harness(demoChatResponder, 70);
  const original = await h.deps.live?.snapshot();
  if (original == null) throw new Error("Expected the scenario's snapshot");
  const c = original.cases[0];
  const event = c?.timeline[0];
  const role = c?.actors.find((a) => a.what === "IAM role");
  const board = dashboardInput();
  const finding = board.findings.find((f) => f.fix !== undefined);
  if (c === undefined || event === undefined || role === undefined || finding?.fix === undefined) {
    throw new Error("Expected the case, timeline, actor and finding fixtures");
  }
  const actor = { ...role, value: estate('<img src=x onerror="alert(1)">') };
  const snapshot: LiveSnapshot = {
    ...original,
    agent: { ...original.agent, state: "rules_only" },
    cases: [{ ...c, timeline: [event], actors: c.actors.map((a) => (a === role ? actor : a)), narrative: [] }],
    previews: [],
  };
  let live = snapshot;
  const readLive = vi.fn(async () => live);
  const controlPlan = vi.fn(() => {
    throw new Error("A question cannot control a plan");
  });
  const source = { version: async () => live.version, snapshot: readLive, controlPlan };
  h.deps.live = source;
  h.clock.now = new Date(snapshot.at);
  await h.state.putDashboardInput(RunId.parse(board.run.run_id), {
    ...board,
    findings: [finding],
  });
  const inventory = demoInventory(h.clock.now.getTime());
  h.deps.footprint = async () => inventory;
  delete h.deps.chat;
  h.deps.recordsChat = recordsChat(h.deps);
  const fromStore = vi.spyOn(h.store, "dashboard");
  const draft = vi.spyOn(h.deps, "newDecisionId");
  const sessions = chatSessions(h.deps);
  const rejectWrite = vi.fn(() => {
    throw new Error("unexpected write");
  });
  const outcomes = new SignOutcomes();
  h.deps.authority = {
    invoke: rejectWrite,
    measureLater: rejectWrite,
    fold: async () => rosterState([ALICE]),
    keeperOf: () => null,
    outcomes,
  };
  h.deps.checks = rejectWrite;
  h.deps.checkAdvisories = rejectWrite;
  h.deps.rules = { inventory: async () => [], preview: async () => null, requestPreview: rejectWrite };
  sessions.record(
    `sub-${ALICE}`,
    {
      id: "chat/prior",
      at: snapshot.at,
      question: "What is happening?",
      case_id: c.case_id,
      answer: { answer: [c.headline], intent: "explain", plan_id: null, cited: [], could_not_check: [] },
    },
    "Prior turn",
  );
  type WriteMethod = Extract<keyof typeof h.state, `put${string}`>;
  const storageWrites = Object.getOwnPropertyNames(Object.getPrototypeOf(h.state)).filter(
    (method): method is WriteMethod => method.startsWith("put"),
  );
  const writePorts: Record<WriteMethod, (...args: never[]) => unknown> = h.state;
  const writes: unknown[] = [
    vi.spyOn(sessions, "record"),
    vi.spyOn(outcomes, "add"),
    vi.spyOn(h.deps, "newEnrolmentId"),
    rejectWrite,
    ...storageWrites.map((method) => vi.spyOn(writePorts, method)),
  ];
  const send = vi.spyOn(h.bucket.client, "send");
  const traceStart = h.bucket.trace.length;
  async function ask(q: string, as = ALICE) {
    const history = structuredClone(sessions.said(`sub-${as}`));
    const res = await h.post(as, path, { q }, CHAT_FORM);
    expect(sessions.said(`sub-${as}`)).toEqual(history);
    for (const write of writes) expect(write).not.toHaveBeenCalled();
    expect(send.mock.calls.every(([command]) => /^(Get|Head|List)/.test(command.constructor.name))).toBe(true);
    expect(draft).not.toHaveBeenCalled();
    expect(controlPlan).not.toHaveBeenCalled();
    expect(h.bucket.trace.slice(traceStart).filter((line) => line.startsWith("s3:put "))).toEqual([]);
    return res;
  }
  async function words(q: string) {
    const res = await ask(q);
    expect(res.status).toBe(200);
    const optionalReads = [
      ...(h.deps.footprint ? [vi.spyOn(h.deps, "footprint")] : []),
      ...(h.deps.vulnsState ? [vi.spyOn(h.deps, "vulnsState")] : []),
      ...(h.deps.advisoryStatus ? [vi.spyOn(h.deps, "advisoryStatus")] : []),
      ...(h.deps.vulnDetail ? [vi.spyOn(h.deps.vulnDetail, "advisory")] : []),
    ];
    const counts = optionalReads.map((spy) => spy.mock.calls.length);
    const reads = readLive.mock.calls.length;
    const trace = h.bucket.trace.length;
    const dashboardReads = fromStore.mock.calls.length;
    const denied = await ask(q, "unlisted@example.com");
    expect(denied.status).toBe(403);
    expect(denied.body).not.toContain('class="chat-words"');
    expect(readLive).toHaveBeenCalledTimes(reads);
    expect(h.bucket.trace.length).toBe(trace);
    expect(fromStore).toHaveBeenCalledTimes(dashboardReads);
    expect(optionalReads.map((spy) => spy.mock.calls.length)).toEqual(counts);
    if (path === "/chat") return res.body.split('<div class="chat-words">')[1]?.split("</div>")[0] ?? "";
    const body = JSON.parse(res.body) as { plan_id: string | null; html: string };
    expect(body.plan_id).toBeNull();
    return body.html.split('<div class="chat-words">')[1]?.split("</div>")[0] ?? "";
  }
  return {
    h,
    ask,
    readLive,
    words,
    fromStore,
    snapshot,
    actor,
    c,
    event,
    finding,
    board,
    inventory,
    setLive: (s: LiveSnapshot) => {
      live = s;
    },
  };
}

describe.each(["/chat", "/api/chat"])("deterministic Chat answers on %s", (path) => {
  it("refuses every failed gate before reading any records", async () => {
    const f = await codeHarness(path);
    const start = f.h.bucket.trace.length;
    const footprint = vi.spyOn(f.h.deps, "footprint");
    const advisory = vi.fn(async () => advisoryModel({ observed_at: f.snapshot.at }));
    f.h.deps.vulnDetail = { advisory, resource: async () => null, where: async () => null, products: async () => null };
    const good = browserHeaders(f.h.deps.identity, ALICE, "POST", path);
    const viewer = browserHeaders(f.h.deps.identity, VIEWER, "POST", path);
    for (const q of [f.c.case_id, "missing"]) {
      const body = new URLSearchParams({ q, intent: f.h.intent(ALICE, CHAT_FORM) }).toString();
      const refused = [
        [401, { ...good, [f.h.deps.identity.header]: "" }, body],
        [403, viewer, body],
        [403, viewer, null],
        [413, good, null],
        [403, { ...good, origin: "https://refused.invalid" }, body],
        [415, { ...good, "content-type": "application/json" }, body],
        [400, good, new URLSearchParams({ q }).toString()],
        [400, good, "intent=wrong&q=help"],
      ] as const;
      for (const [status, headers, payload] of refused) {
        const res = await handleConsoleRequest({ method: "POST", url: path, headers, body: payload }, f.h.deps);
        expect(res.status).toBe(status);
        expect(res.body).not.toContain(f.c.case_id);
      }
    }
    expect(f.readLive).not.toHaveBeenCalled();
    expect(f.fromStore).not.toHaveBeenCalled();
    expect(footprint).not.toHaveBeenCalled();
    expect(advisory).not.toHaveBeenCalled();
    expect(f.h.bucket.trace).toHaveLength(start);
  });

  it("resolves displayed IDs and reports a missing case", async () => {
    const f = await codeHarness(path);
    expect(await f.words(`What happened in case ${f.c.case_id.slice(0, 8)}?`)).toBe(
      await f.words(`What happened in case ${caseRef(f.c.case_id)}?`),
    );
    expect(await f.words(`How do I fix finding ${f.finding.fid.slice(2)}?`)).toBe(
      await f.words(`How do I fix finding ${f.finding.fid}?`),
    );
    const missing = await f.words("What happened in case ffffffff?");
    expect(missing).toContain("No matching case");
    expect(missing).not.toContain("outside what Chat answers");
  });

  it("reports closed and merged cases, and lists the observed cases on Help without refreshing", async () => {
    const f = await codeHarness(path);
    const old = "c".repeat(64);
    f.setLive({ ...f.snapshot, cases: [{ ...f.c, status: "closed", merged_from: [old] }] });
    const words = await f.words(`case ${old}`);
    expect(words).toContain("Closed");
    expect(words).toContain(`href="/c/${f.c.case_id}"`);
    expect(await f.words(`case ${caseRef(old)}`)).toContain("Closed");
    f.readLive.mockClear();
    const trace = f.h.bucket.trace.length;
    expect(await f.words("Help")).toContain(caseRef(f.c.case_id));
    expect(await f.words("unknown")).not.toContain(f.c.case_id);
    expect(f.readLive).not.toHaveBeenCalled();
    expect(f.h.bucket.trace).toHaveLength(trace);
  });

  it("uses displayed names and distinguishes a role from other identities with the same name", async () => {
    const f = await codeHarness(path);
    const name = estate("déploy");
    f.setLive({ ...f.snapshot, cases: [{ ...f.c, actors: f.c.actors.map((a) => ({ ...a, value: name })) }] });
    const q = quarantineShown(name.estate);
    const hit = await f.words(`Who created role ${q}?`);
    expect(hit).toContain("created role");
    expect(hit).toContain("#ev-ct-r-export");
    expect(hit).toContain(isoSecondWords(f.c.evidence.find((e) => e.name === "CreateRole")?.at ?? ""));
    expect(await f.words(`Tell me about identity ${q}`)).toContain("More than one identity");
    f.setLive({
      ...f.snapshot,
      cases: [{ ...f.c, actors: f.c.actors.map((a) => ({ ...a, value: name, what: "IAM user" })) }],
    });
    expect(await f.words(`Tell me about role ${q}`)).toContain("No matching identity");
  });

  it("states the scope limit of a creator miss even when the case records are fresh", async () => {
    const f = await codeHarness(path);
    f.h.clock.now = new Date(f.snapshot.at);
    const reply = await f.words("Who created the IAM role unknown?");
    expect(reply).toContain("No role creation with a recorded caller");
    expect(reply).toContain("cannot establish whether this role");
    expect(reply).toContain('href="/settings#watching"');
    expect(reply).toContain(isoSecondWords(f.snapshot.at));
  });

  it("suggests the exact evidence page for an unsupported question with a finding reference", async () => {
    const f = await codeHarness(path);
    const reply = await f.words(`Who approved the fix for ${f.finding.fid}?`);
    expect(reply).toContain("outside what Chat answers");
    expect(reply).toContain(`href="/${f.finding.fid}"`);
    expect(f.readLive).not.toHaveBeenCalled();
  });

  it("keeps an unread snapshot independent of the board and install inventory", async () => {
    const f = await codeHarness(path);
    f.readLive.mockRejectedValue(new Error("snapshot unavailable"));
    expect(await f.words("coverage")).toContain(isoSecondWords(f.board.run.started).slice(0, 11));
    expect(f.readLive).not.toHaveBeenCalled();
    f.fromStore.mockResolvedValue({ ...f.board, findings: [{ ...f.finding, evidence: [] }] });
    expect(await f.words(`How do I fix finding ${f.finding.fid}?`)).toContain(escHtml(f.finding.fix ?? ""));
    expect(f.readLive).not.toHaveBeenCalled();
    const cost = await f.words("costs");
    expect(cost).toContain(money(f.inventory.totals.usd_month_fixed));
    expect(cost).toContain("could not be read");
    expect(cost).toContain(isoSecondWords(f.inventory.at));
    expect(await f.words("Tell me about case missing")).toContain("could not be read");
  });

  it("dates stale events and negative answers", async () => {
    const f = await codeHarness(path);
    f.h.clock.now = new Date(Date.parse(f.snapshot.at) + 86_400_000);
    const events = await f.words("What changed in the last hour?");
    expect(events).toContain("does not cover the rest");
    expect(events).toContain(isoSecondWords(f.snapshot.at));
    const creator = await f.words("Who created role unknown");
    expect(creator).toContain('href="/install#health"');
    expect(creator).toContain(isoSecondWords(f.snapshot.at));
    expect(creator).not.toContain("No role creation");
    f.h.deps.footprint = () => Promise.reject(new Error("inventory declined"));
    const costs = await f.words("costs");
    expect(costs).toContain("could not be read");
    expect(costs).toContain(isoSecondWords(f.snapshot.at));
    expect(costs).toContain(escHtml(f.snapshot.footprint.price_source));
    expect(costs).not.toContain("AI today");
  });

  it("reads the run's account scopes and reports separately when they could not be read", async () => {
    const f = await codeHarness(path);
    const accounts = vi.spyOn(f.h.state, "getDashboardAccountReads").mockResolvedValue({
      v: 2,
      generation: 1,
      scope_hash: "a".repeat(64),
      total_accounts: 1,
      rows: [
        {
          account: "222222222222",
          planned: 4,
          completed: 0,
          result: "failed",
          global: false,
          regions: [],
          assume_role_denied: 4,
          last_full: null,
        },
      ],
    });
    const hit = await f.words("coverage");
    expect(hit).toContain("blocked 4 planned scopes");
    accounts.mockRejectedValue(new Error("unread"));
    expect(await f.words("coverage")).toContain("account read totals could not be read");
  });

  it("uses the finding page's resumed-trail fix and distinguishes missing from unread boards", async () => {
    const f = await codeHarness(path);
    const first = f.c.evidence[0];
    if (!first) throw new Error("expected an event");
    const stop = { ...first, name: "StopLogging", event_id: "stopped", id: "ev/t-stopped" };
    const start = {
      ...first,
      name: "StartLogging",
      event_id: "resumed",
      id: "ev/t-resumed",
      at: new Date(Date.parse(stop.at) + 1000).toISOString(),
    };
    f.setLive({
      ...f.snapshot,
      cases: [
        {
          ...f.c,
          evidence: [...f.c.evidence, stop, start],
          dark: [],
          timeline: [...f.c.timeline, { ...f.event, id: "t/back-resumed", at: start.at, cites: [stop.id, start.id] }],
        },
      ],
    });
    f.fromStore.mockResolvedValue({ ...f.board, findings: [{ ...f.finding, evidence: ["t/stopped"] }] });
    const hit = await f.words(`How do I fix finding ${f.finding.fid}?`);
    expect(hit).toContain("Nothing to restore");
    expect(hit).not.toContain(escHtml(f.finding.fix ?? ""));
    f.readLive.mockRejectedValueOnce(new Error("snapshot unread"));
    const withoutLive = await f.words(`How do I fix finding ${f.finding.fid}?`);
    expect(withoutLive).toContain("could not be read");
    expect(withoutLive).toContain(escHtml(f.finding.fix ?? ""));
    const hourly = f.h.state.withProfile("log");
    vi.spyOn(hourly, "getDashboardCurrent").mockRejectedValue(new Error("hourly unread"));
    vi.spyOn(f.h.state, "withProfile").mockReturnValue(hourly);
    expect(await f.words("How do I fix finding f/2222222222?")).toContain("could not be read");
  });

  it("uses the advisory page's unread and unmatched scan decisions before asking for an advisory", async () => {
    const f = await codeHarness(path);
    const advisory = vi.fn(async () => advisoryModel({ observed_at: f.snapshot.at }));
    f.h.deps.vulnDetail = { advisory, resource: async () => null, where: async () => null, products: async () => null };
    f.h.deps.vulnsState = async () => ({
      kind: "unmatched",
      reason: "not_matched",
      scan_ms: Date.parse(f.snapshot.at),
      next_scan_ms: null,
    });
    expect(await f.words("Are we affected by CVE-2026-12345?")).toContain("did not match");
    f.h.deps.vulnsState = async () => ({ kind: "unread", part: "results", since_ms: Date.parse(f.snapshot.at) });
    expect(await f.words("CVE-2026-12345")).toContain("could not read");
    expect(advisory).not.toHaveBeenCalled();
    expect(f.readLive).not.toHaveBeenCalled();
  });

  it("looks up the named case and cites it without substituting another case", async () => {
    const f = await codeHarness(path);
    const q = `What happened in case ${caseRef(f.c.case_id)}?`;
    expect(await f.words(q)).toContain(`href="/c/${f.c.case_id}"`);
    expect(await f.words(`Tell me about case "${caseName(f.c)}"`)).toContain(`href="/c/${f.c.case_id}"`);
    const missing = await f.words(`What happened in case k/${"f".repeat(12)}?`);
    expect(missing).toContain("No matching case in the record.");
    expect(missing).not.toContain(f.c.case_id);
    const denied = await f.ask(q, VIEWER);
    expect(denied.status).toBe(403);
    expect(denied.body).not.toContain(f.c.case_id);
  });

  it("looks up a named role or identity and cites its copied text on the case", async () => {
    const f = await codeHarness(path);
    for (const kind of ["role", "identity"]) {
      const q = `Tell me about ${kind} ${f.actor.value.estate}`;
      const hit = await f.words(q);
      expect(hit).toMatch(new RegExp(`href="/c/${f.c.case_id}#(?:ev-|actor-)`));
      expect(hit).toContain(`<span class="nm-q">‹</span>${escHtml(f.actor.value.estate)}`);
      expect(hit).not.toContain("<img");
      const denied = await f.ask(q, VIEWER);
      expect(denied.status).toBe(403);
      expect(denied.body).not.toContain("alert(1)");
    }
    expect(await f.words("Tell me about role absent")).toContain("No matching identity in the case records.");
  });

  it("finds a role session recorded only in the timeline", async () => {
    const f = await codeHarness(path);
    f.setLive({
      ...f.snapshot,
      cases: [
        {
          ...f.c,
          findings: [f.finding.fid as (typeof f.c.findings)[number]],
          timeline: [
            {
              ...f.event,
              actor_ids: [],
              sentence: ["The role session ", estate("report-reader/job"), " made the call."],
            },
          ],
        },
      ],
    });
    const hit = await f.words("What is the IAM role report-reader?");
    const session = await f.words("Show me the role session report-reader/job");
    expect(session).toContain("appears on the case timeline");
    expect(hit).toContain(`href="/c/${f.c.case_id}"`);
    expect(hit).toContain(`href="/${f.finding.fid}"`);
    expect(hit).not.toContain("No matching identity");
  });

  it("includes case openings inside the requested hour", async () => {
    const f = await codeHarness(path);
    const end = Date.parse(f.snapshot.at);
    const opened_at = new Date(end - 20 * 60_000).toISOString();
    const c = { ...f.c, opened_at, timeline: [] };
    const other = { ...c, case_id: "a".repeat(64) };
    f.setLive({ ...f.snapshot, cases: [c, other] });
    f.h.clock.now = new Date(end + 11 * 60_000);
    const answer = await f.words("What changed in the last hour?");
    expect(answer.match(/opened at/g)).toHaveLength(2);
    expect(answer).toContain(`href="/c/${c.case_id}"`);
    expect(answer).toContain(`href="/c/${other.case_id}"`);
    expect(answer).not.toContain("No case events");
  });

  it("includes both ends of the requested time window and cites the event in its own case", async () => {
    const f = await codeHarness(path);
    const q = "What changed in the last hour?";
    const at = Date.parse(f.event.at);
    f.setLive({
      ...f.snapshot,
      cases: [{ ...f.c, timeline: [f.event], opened_at: new Date(at - 3_600_002).toISOString() }],
    });
    const href = `href="/c/${f.c.case_id}#ev-${f.event.cites[0]?.slice(3)}"`;
    f.h.clock.now = new Date(at);
    expect(await f.words(q)).toContain(href);
    f.h.clock.now = new Date(at + 3_600_000);
    expect(await f.words(q)).toContain(href);
    for (const outside of [at - 1, at + 3_600_001]) {
      f.h.clock.now = new Date(outside);
      expect(await f.words(q)).toContain("No case events in that window in the available record.");
    }
    const denied = await f.ask(q, VIEWER);
    expect(denied.status).toBe(403);
    expect(denied.body).not.toContain(href);
  });

  it("cites coverage receipts and says when no scope was recorded", async () => {
    const f = await codeHarness(path);
    const q = "What is the coverage?";
    const hit = await f.words(q);
    expect(hit).toContain(`href="/runs/${f.board.run.run_id}"`);
    expect(hit).toContain("The full scan of");
    expect(hit).toMatch(/did not complete|refused|blocked/);
    f.fromStore.mockResolvedValueOnce({ ...f.board, coverage: { ...f.board.coverage, receipts: [] } });
    expect(await f.words(q)).toContain("No coverage receipts in the record.");
    expect((await f.ask(q, VIEWER)).status).toBe(403);
  });

  it("cites remediation saved for the named finding and refuses unknown findings", async () => {
    const f = await codeHarness(path);
    const q = `How do I fix finding ${f.finding.fid}?`;
    const hit = await f.words(q);
    expect(hit).toContain(escHtml(f.finding.fix ?? ""));
    expect(hit).toContain(`href="/f/${f.finding.fid.slice(2)}"`);
    for (const bareQ of [
      `How do I fix finding ${f.finding.fid.slice(2)}?`,
      `Remediation for ${f.finding.fid.slice(2)}`,
    ]) {
      const bareId = await f.words(bareQ);
      expect(bareId).toContain(escHtml(f.finding.fix ?? ""));
      expect(bareId).toContain(`href="/f/${f.finding.fid.slice(2)}"`);
    }
    expect(await f.words("How do I fix finding f/2222222222?")).toContain("No matching finding in the scan records.");
    f.fromStore.mockClear();
    const denied = await f.ask(q, VIEWER);
    expect(denied.status).toBe(403);
    expect(f.fromStore).not.toHaveBeenCalled();
  });

  it("cites install costs from the inventory and keeps a missing estimate distinct from zero", async () => {
    const f = await codeHarness(path);
    const q = "What does Warden cost to run?";
    const hit = await f.words(q);
    expect(hit).toContain(money(f.inventory.totals.usd_month_fixed));
    expect(hit).toContain('href="/install#footprint"');
    f.h.deps.footprint = async () => null;
    f.setLive({ ...f.snapshot, footprint: { ...f.snapshot.footprint, lines: [], usd_month_fixed: 0 } });
    expect(await f.words(q)).toContain("No install cost estimate is recorded.");
    expect((await f.ask(q, VIEWER)).status).toBe(403);
  });

  it("lists supported questions for help and rejects unsupported actions without saving a turn", async () => {
    const f = await codeHarness(path);
    const help = await f.words("Help");
    expect(help).toContain("What happened in case");
    expect(help).toContain('href="/chat"');
    expect(help).toContain("Who created role");
    const unknown = await f.words("Block them and create a draft");
    expect(unknown).toContain("That question is outside what Chat answers.");
    expect(unknown).toContain("What happened in case");
    expect(f.readLive).not.toHaveBeenCalled();
    expect(f.fromStore).not.toHaveBeenCalled();
    expect((await f.ask("Help", VIEWER)).status).toBe(403);
    expect((await f.h.get(ALICE, "/chat")).body).not.toContain("Block them and create a draft");
  });

  it("answers the page form without script when there are no open cases and leaves no transcript", async () => {
    const f = await codeHarness(path);
    f.setLive({ ...f.snapshot, cases: [], plans: [] });
    expect((await f.h.get(ALICE, "/chat")).body).toContain('data-chat="page"');
    const res = await f.h.post(ALICE, "/chat", { q: "What is the coverage?" }, CHAT_FORM);
    expect(res.status).toBe(200);
    expect(res.body).toContain(`href="/runs/${f.board.run.run_id}"`);
    expect((await f.h.get(ALICE, "/chat")).body).not.toContain("The full scan made");
  });

  it("keeps advisory questions cited and treats text inside an identity name as data", async () => {
    const f = await codeHarness(path);
    const advisory = vi.fn(async () => advisoryModel({ observed_at: f.snapshot.at }));
    f.h.deps.vulnDetail = {
      advisory,
      resource: async () => null,
      products: async () => null,
      where: async () => null,
    };
    const q = "Are we affected by CVE-2026-12345?";
    const hit = await f.words(q);
    expect(hit).toContain(isoSecondWords(f.snapshot.at));
    expect(hit).toContain('href="/vulnerabilities/a/CVE-2026-12345"');
    expect(advisory).toHaveBeenCalledOnce();
    expect(await f.words("Do we run anything hit by cve-2026-12345, please")).toContain(
      'href="/vulnerabilities/a/CVE-2026-12345"',
    );
    advisory.mockClear();
    expect(await f.words(`Tell me about identity "${q}"`)).toContain("No matching identity in the case records.");
    expect(advisory).not.toHaveBeenCalled();
    expect((await f.h.get(ALICE, "/chat")).body).not.toContain(q);
  });
});
