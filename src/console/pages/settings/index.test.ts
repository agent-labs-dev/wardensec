import { describe, expect, it, vi } from "vitest";
import { ALERT_TEST_ROUTE_WORDS, ALERT_TEST_ROUTES } from "../../../authority/kernel/kinds/witness-test.js";
import { RunId } from "../../../model/primitives.js";
import { SCAN_KIND_WORDS } from "../../../obs/words.js";
import { dashRunId } from "../../../render/__fixtures__/dashboard.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { dumpViolations } from "../../words/plain.js";
import { dateTimeWords } from "../../words/when.js";
import { bodiesOf, K1, Ledger, MIN, newKey, restraint, run } from "../__fixtures__/authority.js";
import { AGENTS_CHECK_FORM } from "./agents.js";
import type { JournalEntry } from "./state.js";

// /settings, seven sections in the command center's frame; /config moved here.

async function harness(L: Ledger | null) {
  const h = await consoleHarness();
  if (L !== null) {
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
  }
  return h;
}

function signed() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  restraint(L, a, "llm.enabled", true, false);
  L.wait(MIN);
  return L;
}

const SECTION_TITLES = ["Watching", "Agents", "Defend", "People", "Alerts", "Exceptions", "License"];

describe("the Settings page", () => {
  it("has seven sections in order, each an anchor in the section list, under Settings in the rail", async () => {
    const h = await harness(signed());
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    expect(res.body).toContain("<title>Settings · Warden AI</title>");
    expect(res.body).toContain('<a href="/settings" aria-current="page">Settings</a>');
    const at = SECTION_TITLES.map((t) => res.body.indexOf(`<h2>${t}</h2>`));
    expect(at.every((i) => i > 0)).toBe(true);
    expect([...at].sort((x, y) => x - y)).toEqual(at);
    for (const id of ["watching", "agents", "defend", "people", "alerts", "exceptions", "licence"]) {
      // Each section is a page of its own, under its tab.
      expect(res.body).toContain(`href="/settings?tab=${id === "exceptions" ? "waits" : id}"`);
      expect(res.body).toContain(`id="${id}"`);
    }
  });

  it("resolves the direct setup links and keeps the existing anchors", async () => {
    const h = await harness(signed());
    for (const [tab, ids] of [
      ["clusters", ["clusters", "w-clusters"]],
      ["license", ["license", "licence"]],
    ] as const) {
      // The index sends an older link to a place on to this page (lines.test.ts).
      const body = (await h.get(ALICE, `/settings?tab=${tab}`)).body;
      for (const id of ids) expect(body.split(`id="${id}"`)).toHaveLength(2);
    }
  });

  it("gives an approver a Change on every row and shows a signed value with who signed it", async () => {
    const h = await harness(signed());
    const res = await everySection(h, ALICE);
    expect(res.body).toContain("Signed by AB on");
    expect(res.body).toContain("<summary>Change</summary>");
    // Each section is a table of rows, a row at its default shows only its value.
    expect(res.body).toContain('<table class="setting-rows">');
    expect(res.body).toContain('data-changed="true"');
    expect(res.body).toContain('action="/authority/policy.change/draft"');
  });

  it("gives a viewer the values and no control", async () => {
    const h = await harness(signed());
    const res = await everySection(h, VIEWER);
    expect(res.status).toBe(200);
    expect(res.body).toContain("You can read these settings. An approver changes them.");
    // The one form a viewer gets is the find by name, which reads.
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toMatch(/<form(?! method="get" action="\/settings" role="search")/);
    expect(main).not.toContain('name="intent"');
  });

  it("shows no value it cannot read: with no ledger it says changes wait and shows the headlines alone", async () => {
    const h = await harness(null);
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Cannot read the signed record: changes wait.");
    // No policy row: only the licence, which has its own read, may show.
    expect(res.body).not.toMatch(/class="setting" id="s-(?!licence")/);
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).not.toContain("<form");
  });

  it("only shows the effective state for a value its reader proves", async () => {
    const h = await harness(signed());
    const res = await everySection(h, ALICE);
    // The one signed row's reader, the scheduled run, ships in this release; nothing else claims anything.
    expect(res.body.match(/class="setting-state">In force</g)?.length).toBe(1);
    expect(res.body).not.toContain("Applied");
  });

  it("links Settings to the newest recorded Notice receipt", async () => {
    const h = await harness(signed());
    const store = h.deps.store;
    const board = await store.dashboard();
    if (board === null) throw new Error("missing board fixture");
    const scan = RunId.parse(board.run.run_id);
    const log = RunId.parse(dashRunId(37));
    const post = {
      instance_id: h.deps.config.config.instance_id,
      push_status: 200 as const,
      digest_sha256: "a".repeat(64),
      attempts: 1,
      payloads: 0,
      notice_published: 4,
    };
    const earlier = "2026-09-10T06:00:00Z";
    const later = "2026-09-10T07:00:00Z";
    await store.state.putPost({
      ...post,
      run_id: scan,
      posted_at: earlier,
      notice_subscriptions: { at: earlier, confirmed: 0, pending: 1 },
    });
    // name the accepted count before the address is confirmed.
    const pending = await everySection(h, ALICE);
    expect(pending.body).toContain("4 notices accepted. The subscription check showed no confirmed email recipients.");
    await store.state.withProfile("log").putPost({
      ...post,
      run_id: log,
      posted_at: later,
      notice_subscriptions: { at: later, confirmed: 1, pending: 0 },
    });
    vi.spyOn(store, "hourly").mockResolvedValue({
      history: null,
      board: { ...board, run: { ...board.run, run_id: log, started: later } },
    });
    const page = await everySection(h, ALICE);
    expect(page.status).toBe(200);
    expect(page.body).toContain(`<a href="/runs/${log}">${SCAN_KIND_WORDS.change} of`);
    expect(page.body).toContain(
      "The Notice topic accepted 4 messages in this run’s delivery round by 10 Sep 2026, 07:00:00 UTC. Email subscriptions checked at 10 Sep 2026, 07:00:00 UTC: 1 confirmed, 0 pending. Inbox delivery is unverified.",
    );
    expect(page.body).not.toContain("0 confirmed, 1 pending.");
  });

  it("shows the held Notice count before email confirmation without claiming inbox delivery", async () => {
    const h = await harness(signed());
    const board = await h.deps.store.dashboard();
    if (board === null) throw new Error("missing scan fixture");
    const at = "2026-09-10T06:00:00Z";
    await h.deps.store.state.putPost({
      instance_id: h.deps.config.config.instance_id,
      run_id: RunId.parse(board.run.run_id),
      posted_at: at,
      push_status: 200,
      digest_sha256: "a".repeat(64),
      attempts: 1,
      payloads: 0,
      notice_held: 4,
      notice_subscriptions: { at, confirmed: 0, pending: 1 },
    });
    const page = await everySection(h, ALICE);
    expect(page.body).toContain("4 notices held for email confirmation.");
    expect(page.body).not.toContain("The Notice topic accepted 4 messages");
  });

  it("keeps standing rules accessible without enabling a legacy model or probe", async () => {
    const h = await harness(signed());
    expect((await everySection(h, ALICE)).body).toContain('<a href="/agents"');
    h.deps.config.installedScanner = true;
    const page = await everySection(h, ALICE);
    expect(page.status).toBe(200);
    expect(page.body).not.toContain('<a href="/agents"');
    expect(page.body).toContain('href="/settings?tab=agents"');
    expect(page.body).toContain('name="key" value="agent.standing_rules"');
    expect(page.body).not.toContain('name="key" value="agents.models"');
    expect(page.body).not.toContain('name="key" value="agents.model_target"');
    expect(page.body).toContain('<a href="/rules"');
    const checks = vi.fn();
    h.deps.checks = checks;
    const refused = await h.post(ALICE, "/settings/agents/check", {}, AGENTS_CHECK_FORM);
    expect(refused.status).toBe(422);
    expect(checks).not.toHaveBeenCalled();
  });

  it("links every routed alert test and delivery channel to its visible Alerts control", async () => {
    const h = await harness(signed());
    const alerts = (await h.get(ALICE, "/settings?tab=alerts")).body;
    const targets = [
      ["email", "s-alert-email"],
      ["Slack", "s-alert-slack"],
      ["webhook", "s-alert-webhooks"],
      ...ALERT_TEST_ROUTES.flatMap((route) => {
        const name = ALERT_TEST_ROUTE_WORDS[route];
        return [name, `Send ${name} test`].map((q) => [q, `s-email-test-${route}`]);
      }),
    ];
    for (const [query, id] of targets) {
      const found = (await h.get(ALICE, `/settings?find=${encodeURIComponent(query ?? "")}`)).body;
      expect(found, query).toContain(`Alerts › <a href="/settings?tab=alerts#${id}">`);
      expect(alerts, query).toContain(`id="${id}"`);
      if (query?.startsWith("Send ")) expect(alerts).toContain(`>${query}</button>`);
    }
    const viewer = (await h.get(VIEWER, "/settings?find=Pager")).body;
    expect(viewer).toContain('href="/settings?tab=alerts#s-email-test-pager">Pager</a>');
    expect(viewer).not.toContain("Send Pager test");
  });

  it("finds a setting by its name or key across the page, folded rows too, each linked to its own page", async () => {
    const h = await harness(signed());
    const page = (await everySection(h, VIEWER)).body;
    expect(page).toContain('<form method="get" action="/settings" role="search" class="settings-find">');
    expect(page).not.toContain("data-find-results");
    for (const q of ["time%20ZONE", "digest.timezone"]) {
      const res = await h.get(VIEWER, `/settings?find=${q}`);
      expect(res.status).toBe(200);
      const start = res.body.indexOf("data-find-results");
      const found = res.body.slice(start, res.body.indexOf("</div>", start));
      expect(res.body).not.toContain('<div class="settings">');
      expect(found).toContain('data-found="digest.timezone"');
      expect(found).toContain('<a href="/settings/change/digest.timezone">Time zone for the digest</a>');
      expect(found).toContain(": UTC</li>");
      expect(found).not.toContain('data-found="llm.enabled"');
    }
    const none = (await h.get(VIEWER, "/settings?find=%3Cno%20such%3E")).body;
    expect(none).toContain("No setting or section matches &quot;&lt;no such&gt;&quot;.");
    expect(none).toContain('value="&lt;no such&gt;"');
  });

  it("answers /config with a permanent redirect to Settings", async () => {
    const h = await harness(signed());
    const res = await h.get(ALICE, "/config");
    expect(res.status).toBe(301);
    expect(res.headers.location).toBe("/settings");
  });
});

describe("refused alert recipients through Settings", () => {
  const block = 'id="alert-recipient-refusal"';

  async function alerts() {
    const L = new Ledger();
    const key = newKey(K1);
    const notice = { channel_id: "C-0000000c", kind: "email", role: "notice", keeper_id: K1, fp: "c".repeat(64) };
    const first = { channel_id: "C-0000000a", kind: "email", role: "alarm", fp: "a".repeat(64) };
    const second = { ...first, channel_id: "C-0000000b", fp: "b".repeat(64) };
    L.genesis([key], undefined, { channels: [notice, first, second] });
    const h = await harness(L);
    const rows: JournalEntry[] = [];
    h.deps.gateJournal = async () => rows;
    const page = async () => {
      h.clock.now = new Date(L.t);
      const response = await everySection(h, VIEWER);
      expect(response.status).toBe(200);
      return response.body;
    };
    const refuse = () => {
      const record = L.put("witness.channels", K1, { channels: [notice, second] }, { key });
      L.wait(73 * 60 * MIN);
      rows.push({
        record_sha256: record.body_sha256,
        outcome: "refused",
        refusal: "GATE_PAGER_RECIPIENT_REQUIRED",
        retry_nonce: "a".repeat(22),
        observed_at_ms: L.t,
      });
      return record;
    };
    const apply = () => {
      const record = L.put("witness.channels", K1, { channels: [notice, first, second] }, { key });
      rows.push({ record_sha256: record.body_sha256, outcome: "applied" });
    };
    return { page, refuse, apply };
  }

  it("shows the newest refused list, reason and ordinary removal instructions", async () => {
    const h = await alerts();
    const record = h.refuse();
    const panel = (await h.page()).split(block)[1]?.split("</div>")[0];
    expect(panel).toContain(dateTimeWords(record.lm));
    expect(panel).toContain(`reported this refusal in its check on ${dateTimeWords(record.lm + 73 * 60 * MIN)}`);
    expect(panel).toContain("kept the last confirmed Pager route");
    expect(panel).toContain('href="#s-ch-row-C-0000000b"');
    expect(panel).not.toContain("C-0000000a");
    expect(panel).not.toContain("are still in effect");
    expect(panel).toContain("keeps a confirmed recipient");
    expect(panel).toContain("usual approval and wait (1 hour with two approvers, 24 hours with one)");
    expect(panel).toContain("new recipient must confirm");
  });

  it("clears the refusal when a later recipient record applies", async () => {
    const h = await alerts();
    h.refuse();
    expect(await h.page()).toContain(block);
    h.apply();
    expect(await h.page()).not.toContain(block);
  });

  it("shows no refusal before the first recipient record", async () => {
    const h = await alerts();
    expect(await h.page()).not.toContain(block);
    h.refuse();
    expect(await h.page()).toContain(block);
  });
});

// (item 4, 2.5; WIRING-AUDIT): a gate row's state comes from the reconcile journal and from nothing else.
describe("gate rows read the reconcile journal", () => {
  const REC = "f".repeat(64);
  const ON = { on: true, regions: ["eu-west-1"], max_gb_per_run: 20 };
  // A fold in which a keeper's flow-log change is in effect (the gate row), the record named REC.
  async function gateHarness(journal: (() => Promise<unknown>) | undefined) {
    const h = await harness(signed());
    const L = signed();
    const state = run(L);
    const withGateRow = {
      ...state,
      policy: { ...state.policy, "sensors.flowlogs": ON },
      policy_changes: { ...state.policy_changes, "sensors.flowlogs": [{ change: {}, class: "loud" }] },
      policy_by: { ...state.policy_by, "sensors.flowlogs": [REC] },
    } as unknown as typeof state;
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("no authority");
    h.deps.authority = { ...authority, fold: () => Promise.resolve(withGateRow) };
    if (journal !== undefined) h.deps.gateJournal = journal as never;
    return h;
  }
  const row = (body: string) => {
    const at = body.indexOf('id="s-sensors-flowlogs"');
    expect(at).toBeGreaterThan(0);
    return body.slice(at, body.indexOf('<div class="setting"', at + 1));
  };

  it("says it waits for the install service with no journal, or when the journal cannot be read", async () => {
    for (const j of [undefined, () => Promise.resolve(null), () => Promise.reject(new Error("AccessDenied"))]) {
      const res = await (await gateHarness(j)).get(ALICE, "/settings?tab=watching");
      expect(row(res.body)).toContain("Signed; waiting for the install service");
      expect(row(res.body)).not.toContain("Applied");
    }
  });

  it("says applying until a run names the record, then Applied or the install service's refusal", async () => {
    const applying = await (await gateHarness(() => Promise.resolve([]))).get(ALICE, "/settings?tab=watching");
    expect(row(applying.body)).toContain("Signed, applying");
    const applied = await (await gateHarness(() => Promise.resolve([{ record_sha256: REC, outcome: "applied" }]))).get(
      ALICE,
      "/settings?tab=watching",
    );
    expect(row(applied.body)).toContain("Applied");
    const refused = await (
      await gateHarness(() =>
        Promise.resolve([{ record_sha256: REC, outcome: "refused", refusal: "GATE_PARAM_UNSIGNED" }]),
      )
    ).get(ALICE, "/settings?tab=watching");
    expect(row(refused.body)).toContain(
      "The signed change did not take effect because the plan did not match the signed value, so sign again to try it.",
    );
  });

  // A reconcile that reset a parameter changed outside the gate is said on Settings, by the parameter's name only; with
  // no drift, or none read, the page says nothing about it.
  it("names the parameters the install service reset, and nothing when there were none or the journal was not read", async () => {
    const h = await gateHarness(() => Promise.resolve([]));
    h.deps.gateDrift = () => Promise.resolve({ at_ms: Date.UTC(2027, 3, 4), params: ["hub.FlowLogsSensor"], held: [] });
    const res = await h.get(ALICE, "/settings");
    expect(res.body).toContain(
      "A setting of this install was changed outside Warden, and the install service set it back to what approvers signed: the network sensor. Set back on 4 Apr 2027, 00:00 UTC.",
    );
    // The setting in words and the time in words: never the template's parameter name or a raw timestamp.
    expect(res.body).not.toContain("FlowLogsSensor");
    expect(res.body).not.toContain("2027-04-04T00:00:00.000Z");
    for (const d of [() => Promise.resolve(null), () => Promise.reject(new Error("AccessDenied"))]) {
      const q = await gateHarness(() => Promise.resolve([]));
      q.deps.gateDrift = d;
      expect((await q.get(ALICE, "/settings")).body).not.toContain("set it back");
    }
  });
});

describe("Settings as rows", () => {
  it("is one table of rows per section, with the sections as tabs and never a disclosure inside a disclosure", async () => {
    const h = await harness(signed());
    const res = await everySection(h, ALICE);
    expect(res.body).toMatch(/<nav class="section-tabs"[^>]* data-settings-tabs/);
    expect(res.body).toContain('<table class="setting-rows">');
    expect(dumpViolations(res.body)).toEqual([]);
    // The signed row opens in full; a row at its default shows only its value.
    const changed =
      /<tr class="setting" id="s-llm-enabled"[^>]*data-changed="true"[\s\S]*?<\/tr>/.exec(res.body)?.[0] ?? "";
    expect(changed).toContain("Signed by AB on");
    const plain = /<tr class="setting" id="s-rules-shadow_days"[^>]*>[\s\S]*?<\/tr>/.exec(res.body)?.[0] ?? "";
    expect(plain).not.toContain("data-changed");
    expect(plain).not.toContain("setting-note");
    // The accounts row offers the picker, never a JSON box.
    const accounts = /<tr class="setting" id="s-scope-accounts"[\s\S]*?<\/tr>/.exec(res.body)?.[0] ?? "";
    expect(accounts).toContain('action="/settings/accounts/draft"');
    expect(accounts).not.toContain("<textarea");
  });

  it("links to parameter status when Watching has no parameter manifest", async () => {
    const h = await harness(signed());
    const watching = (await h.get(ALICE, "/settings?tab=watching")).body;
    expect(watching).toContain('href="/install/reference/parameters#parameters">View parameter status</a>');
    expect(watching).not.toMatch(/#param-hub-(TrailLogGroupName|ReconEnabled)/);
    const destination = await h.get(ALICE, "/install/reference/parameters");
    expect(destination.body).toContain('id="parameters"');
  });

  it("prefills only valid rule subjects for the editable signed change", async () => {
    const h = await harness(signed());
    for (const subject of ["V-001", "V-012a", "V-12", "V-001xx", "P-001"]) {
      const page = await h.get(ALICE, `/settings/change/rules.status?subject=${subject}`);
      expect(page.status).toBe(200);
      const valid = subject === "V-001" || subject === "V-012a";
      const field = page.body.match(/<input [^>]*name="subject" maxlength="8"[^>]*>/)?.[0];
      expect(field).toContain(`value="${valid ? subject : ""}"`);
      expect(field).not.toMatch(/readonly|disabled|type="hidden"/);
      expect(page.body).toContain('action="/authority/policy.change/draft"');
    }
  });

  it("gives a folded row its Change form over the page and its own Change page, and a viewer the value without it", async () => {
    const h = await harness(signed());
    const page = (await everySection(h, ALICE)).body;
    const pop =
      /<div class="setting-change setting-pop" id="s-rules-shadow_days-change" popover>[\s\S]*?<\/div>/.exec(
        page,
      )?.[0] ?? "";
    expect(page).toContain('popovertarget="s-rules-shadow_days-change"');
    expect(pop).toContain('action="/authority/policy.change/draft"');
    expect(pop).toContain('name="key" value="rules.shadow_days"');
    expect(pop).toContain('href="/settings/change/rules.shadow_days"');
    expect((await everySection(h, VIEWER)).body).not.toContain("popovertarget=");
    const res = await h.get(ALICE, "/settings/change/rules.shadow_days");
    expect(res.status).toBe(200);
    expect(res.body).toMatch(/<h1>[^<]+<\/h1>/);
    expect(res.body).toContain('action="/authority/policy.change/draft"');
    expect(res.body).toContain('href="/settings#s-rules-shadow_days"');
    expect(dumpViolations(res.body)).toEqual([]);
    const viewer = await h.get(VIEWER, "/settings/change/rules.shadow_days");
    expect(viewer.status).toBe(200);
    expect(viewer.body).not.toContain('action="/authority/policy.change/draft"');
    expect((await h.get(ALICE, "/settings/change/no.such.key")).status).toBe(404);
  });
});
