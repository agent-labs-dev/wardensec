import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type AgentRole, agentModelChoices } from "../src/authority/kernel/policykeys/intel.js";
import { POLICY_DEFAULTS } from "../src/authority/kernel/policykeys.js";
import { DEMO_ESTATE_ACCOUNTS, demoEstateBoard } from "../src/console/__fixtures__/big-board.js";
import { demoChatResponder } from "../src/console/__fixtures__/demo-chat.js";
import { DEMO_HUB, DEMO_POSTURE_FACTS, DEMO_RELEASE, demoTelemetry } from "../src/console/__fixtures__/demo-install.js";
import { DEMO_MODELS, demoUlid, distinctCheckWords } from "../src/console/__fixtures__/demo-plans.js";
import { unchip } from "../src/console/__fixtures__/names.js";
import { listedRuleRow } from "../src/console/__fixtures__/rule-list.js";
import { CASE_OPEN_S, FIRST_CALL_S, PLAN_READY_S } from "../src/console/__fixtures__/scenarios.js";
import { NOW } from "../src/console/__fixtures__/signing.js";
import { RAIL } from "../src/console/html.js";
import { sentenceText } from "../src/console/model/cases.js";
import { AGENTS_STATUS_WORDS, CHAT_STATE_WORDS, RECORD_WORDS } from "../src/console/model/live-state.js";
import { caseTitle } from "../src/console/pages/case.js";
import { HEALTH_NOT_READ, healthChrome, validHealth } from "../src/console/pages/health.js";
import { roleCall } from "../src/console/pages/settings/agents.js";
import { CASE_PAGE_WORDS } from "../src/console/words/case-response.js";
import { CODE_CHAT_DESCRIPTION } from "../src/console/words/code-chat.js";
import {
  caseHeadline,
  DETECT_TO_PLAN_PROMISE_S,
  NOW_ATTACK_WORDS,
  originKeyEnd,
} from "../src/console/words/contain.js";
import { DEFEND_ACCESS_WORDS } from "../src/console/words/defend-access.js";
import { DEFEND_CHOSEN_WORDS } from "../src/console/words/defend-setup.js";
import { dumpViolations, plainViolations, remnantViolations, screenText } from "../src/console/words/plain.js";
import { DEFEND_WORDS, LICENCE_WORDS, SETTINGS_PAGE } from "../src/console/words/settings.js";
import { parseInventory } from "../src/footprint/record.js";
import { stateKeys, statePrefix } from "../src/model/manifest.js";
import { postureFactsOf } from "../src/posture/facts.js";
import { CHECK_COPY } from "../src/render/check-copy.js";
import { escHtml } from "../src/render/dashboard.js";
import { loadCatalog } from "../src/rules/catalog.js";
import { TEST_LICENSE_KEY_FILE } from "../src/testing/authority-run.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../src/verifier/heartbeat.js";
import { BUILT_ACTS } from "../src/verifier/judge/actor-acts.js";
import { FUNCTION_ENTRIES } from "./build-lambda.js";
import { freshConsole } from "./console-fresh.js";
import {
  ATTACK_SUSPECTED,
  DAY_MS,
  DEMO_DEFEND_CLASSES,
  demoSignerPage,
  describeHandoff,
  kubeStub,
  LOCAL_SCENARIOS,
  type LocalConsole,
  type LocalResponse,
  localConsole,
  warrantPage,
} from "./console-local.js";

// the local console is wired through the same authority path as the deployed one (command.ts wireAuthority), over an
// in-memory ledger founded by alice with bob confirmed and the viewer reading. Before this the harness wired no
// authority: /settings said it could not read the ledger and /defend answered 503.

const as = (who: string) => ({ cookie: `wardensec_local_as=${who}` });

async function get(c: LocalConsole, who: string, path: string): Promise<LocalResponse & { body: string }> {
  const out = await c.serve({ method: "GET", url: path, headers: as(who), body: "" });
  return { ...out, body: String(out.body) };
}

/**
 * Install after the first signature, by the page that owns each part: health on Install itself, every reference
 * section on its own page. Each must answer 200.
 */
async function installPage(c: LocalConsole, who: string, path: InstallPage): Promise<string> {
  const page = await get(c, who, path);
  expect(page.status, path).toBe(200);
  return page.body;
}
const INSTALL_PAGES = [
  "/install",
  "/install/pieces",
  "/install/reference/footprint",
  "/install/reference/version",
  "/install/reference/checks",
  "/install/reference/door",
  "/install/reference/placement",
  "/install/reference/parameters",
  "/install/reference/uninstall",
] as const;
type InstallPage = (typeof INSTALL_PAGES)[number];

async function post(c: LocalConsole, who: string, path: string, fields: Record<string, string>) {
  const out = await c.serve({
    method: "POST",
    url: path,
    headers: as(who),
    body: new URLSearchParams(fields).toString(),
  });
  return { ...out, body: String(out.body) };
}

// The first policy form on the page for `key`: its hidden fields, as a browser would post them.
function formFor(html: string, key: string): Record<string, string> {
  const forms = html.match(/<form method="post" action="\/authority\/policy\.change\/draft"[\s\S]*?<\/form>/g) ?? [];
  const form = forms.find((f) => f.includes(`name="key" value="${key}"`));
  if (form === undefined) throw new Error(`no Change form for ${key}`);
  const fields: Record<string, string> = {};
  for (const m of form.matchAll(/<input type="hidden" name="([a-z_]+)" value="([^"]*)">/g)) {
    fields[m[1] as string] = (m[2] as string).replace(/&quot;/g, '"').replace(/&amp;/g, "&");
  }
  return fields;
}

describe("the local console reads the board from the env it is given", { timeout: 60_000 }, () => {
  // The demo export hands localConsole an env of its own; a real board path in the operator's shell must not reach it.
  it("ignores WARDEN_LOCAL_BOARD in the process env when the caller passes its own env", async () => {
    const missing = join(fileURLToPath(new URL(".", import.meta.url)), "no-such-board-for-this-test.json");
    const before = process.env.WARDEN_LOCAL_BOARD;
    process.env.WARDEN_LOCAL_BOARD = missing;
    try {
      const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
      expect((await get(c, "alice", "/findings")).status).toBe(200);
    } finally {
      if (before === undefined) delete process.env.WARDEN_LOCAL_BOARD;
      else process.env.WARDEN_LOCAL_BOARD = before;
    }
    // and the env it is given is read: the same path there is opened, and is missing
    await expect(localConsole({ WARDEN_LOCAL_BOARD: missing })).rejects.toThrow(/ENOENT/);
  });
});

// The chip beside Home's sentence: Under attack while the strip's case is live, else the calm chip's own words.
function chipOf(html: string): string {
  const attack = /<a class="pill health health-under-attack" data-rail-attack[^>]*>/.exec(html)?.[0];
  if (attack !== undefined && !attack.includes(" hidden")) return "Under attack";
  const calm = /<span class="rail-calm" data-rail-calm[^>]*>(.*?)<\/span><\/span>/s.exec(html)?.[1] ?? "";
  return calm.replace(/<[^>]+>/g, "").trim();
}

describe("Home's sentence and the rail's chip (UX-HOME)", { timeout: 600_000 }, () => {
  it.each([...LOCAL_SCENARIOS])("never disagree on Home in the %s scenario", async (scenario) => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario });
    const html = (await get(c, "alice", "/")).body;
    const h1 = (/<main[^>]*>.*?<h1>(.*?)<\/h1>/s.exec(html)?.[1] ?? "").replace(/<[^>]+>/g, "").trim();
    const chip = chipOf(html);
    expect(chip, scenario).not.toBe("");
    // Quiet on one side only when quiet on the other; before the first scan the chip is that wait's own pill.
    expect(chip === "All quiet", `${scenario}: "${h1}" beside "${chip}"`).toBe(h1 === "All quiet.");
  });
});

describe("the local console", { timeout: 60_000 }, () => {
  it("shows every Settings section's rows with Change buttons, and /defend answers 200", async () => {
    const c = await localConsole({});
    const settings = await get(c, "alice", "/settings");
    expect(settings.status).toBe(200);
    expect(settings.body).not.toContain("Cannot read the ledger");
    expect(settings.body).not.toContain(SETTINGS_PAGE.no_ledger);
    expect(settings.body).toContain('<details class="setting-change"');
    expect((await get(c, "alice", "/defend")).status).toBe(200);
    expect((await get(c, "bob", "/settings")).body).toContain('<details class="setting-change"');
    const viewer = await get(c, "viewer", "/settings");
    expect(viewer.status).toBe(200);
    expect(viewer.body).not.toContain('<details class="setting-change"');
  });

  it("does not sign a retired plan control as a decision", () => {
    const old = { v: 1, return: "/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/control/decide", intent: "old", body: {} };
    for (const reply of [old, { ...old, kind: "plan_control" }]) {
      expect(describeHandoff(Buffer.from(JSON.stringify(reply)).toString("base64url"), null)).toBeNull();
    }
  });

  it("drafts a Change, signs it with the local signer, and the row shows who signed it", async () => {
    const c = await localConsole({});
    const settings = await get(c, "alice", "/settings");
    // The demo's own signed settings (its sensitive buckets) already say who signed them; this change adds one more.
    const signedLines = (html: string) => html.match(/Signed by [^<]+ on /g)?.length ?? 0;
    const before = signedLines(settings.body);
    // Settings › Agents: turn the agents off. A restraint, so it takes effect once signed.
    const fields = {
      ...formFor(settings.body, "llm.enabled"),
      op: "set",
      v: "false",
      note: "Agents off for the demo.",
    };
    const draft = await post(c, "alice", "/authority/policy.change/draft", fields);
    expect(draft.status, draft.body.slice(0, 400)).toBe(200);
    const m = /href="\/__local\/warrant#([A-Za-z0-9_-]+)"/.exec(draft.body);
    expect(m, "the warrant link points at the local signer").not.toBeNull();
    expect((await get(c, "alice", "/__local/warrant")).status).toBe(200);
    const decided = await post(c, "alice", "/__local/warrant", { handoff: m?.[1] ?? "" });
    const said = (/<main[\s\S]*?<\/main>/.exec(decided.body)?.[0] ?? "").replace(/<[^>]+>/g, " ");
    expect(decided.status, said.slice(0, 600)).toBe(200);
    expect(decided.body).toContain("The ledger writer wrote this decision at position");
    const after = await get(c, "alice", "/settings");
    expect(signedLines(after.body)).toBe(before + 1);
    // The viewer holds no key: the local signer refuses rather than sign as someone.
    expect((await post(c, "viewer", "/__local/warrant", { handoff: m?.[1] ?? "" })).status).toBe(403);
  });

  // the demo's run clock agrees with itself. The board's last run, its post and the CronJob's last fire sit on the
  // schedule's grid before the console's clock, so Setup's last-run and schedule rows read in place. Setup's rows are
  // Install › Placement and console now.
  it("reads the last run and the schedule in place on Install", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const setup = await get(c, "alice", "/install/reference/placement");
    expect(setup.status).toBe(200);
    for (const row of ["S4", "S7"]) {
      const m = new RegExp(`<tr data-row="${row}">[\\s\\S]*?</tr>`).exec(setup.body)?.[0] ?? "";
      expect(m, row).toContain('<span class="pill ok">in place</span>');
    }
    expect(setup.body).not.toContain("no longer the current run");
    expect(setup.body).not.toContain("has not arrived");
  });

  it("lists the release's parameters on Install, and every Change link to a parameter lands on its row", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    // After the first signature the parameters are Install's reference page, one link from Install.
    expect((await get(c, "alice", "/install")).body).toContain('href="/install/reference/parameters"');
    const install = await get(c, "alice", "/install/reference/parameters");
    expect(install.status).toBe(200);
    expect(install.body).not.toContain("parameter list could not be read");
    expect(install.body).toMatch(/<table class="params">/);
    const reference = install;
    let links = 0;
    for (const path of ["/install/reference/placement", "/settings"]) {
      const page = await get(c, "alice", path);
      for (const m of page.body.matchAll(/href="\/install\/reference\/parameters#(param-[^"]+)"/g)) {
        links += 1;
        expect(reference.body, `${path} -> #${m[1]}`).toContain(`id="${m[1]}"`);
      }
    }
    expect(links).toBeGreaterThan(0);
    // Each row leads with what the parameter is in words, its template name muted under it.
    const heads = [...install.body.matchAll(/<tr id="param-[^"]+"[^>]*><th scope="row">([\s\S]*?)<\/th>/g)].map(
      (m) => m[1] ?? "",
    );
    expect(heads.length).toBeGreaterThan(0);
    for (const h of heads) expect(h).toMatch(/^[A-Z][^<]* <code class="muted">[A-Za-z0-9]+<\/code>$/);
    expect(install.body).toContain('Alert email <code class="muted">AlertEmail</code>');
    expect(install.body).toContain('Trail log group name <code class="muted">TrailLogGroupName</code>');
    // A parameter no record changed keeps the value it was installed with, and the page says that, not "no value".
    expect(install.body).not.toContain("The ledger has signed no value for it.");
  });

  // the local signer shows the kernel's words for the record it is about to sign, above the exact record, which stays
  // fully visible on request; it still signs exactly the hand-off's bytes.
  it("describes the record in the kernel's words above the exact record", async () => {
    const c = await localConsole({});
    const settings = await get(c, "alice", "/settings");
    const fields = { ...formFor(settings.body, "llm.enabled"), op: "set", v: "false", note: "Agents off." };
    const draft = await post(c, "alice", "/authority/policy.change/draft", fields);
    const m = /href="\/__local\/warrant#([A-Za-z0-9_-]+)"/.exec(draft.body);
    const handoff = m?.[1] ?? "";
    const page = await get(c, "alice", "/__local/warrant");
    expect(page.body).toContain('<details class="exact-record"');
    const said = await c.serve({
      method: "POST",
      url: "/__local/warrant/describe",
      headers: as("alice"),
      body: handoff,
    });
    expect(said.status).toBe(200);
    const d = JSON.parse(String(said.body)) as { sentence: string; lines: string[]; exact: string };
    // the setting's headline and its value before and after, the before proven by the body's signed hash.
    expect(d.sentence).toBe("Agents may read findings: On to Off.");
    expect(d.sentence).not.toContain("llm.enabled");
    expect(d.lines.join(" ")).toContain("Approvals needed");
    const body = JSON.parse(Buffer.from(handoff, "base64url").toString("utf8")).body as string;
    expect(d.exact).toBe(body);
    expect(d.lines.join(" ")).not.toMatch(/\bmail/i);
    const bad = await c.serve({ method: "POST", url: "/__local/warrant/describe", headers: as("alice"), body: "x" });
    expect(bad.status).toBe(400);
  });
});

// one demo story. The attack and suspected scenarios sign Defend plans, so their install holds a Defend licence and
// Defend on with the kinds of action those plans take; Settings › Defend, the Defend page and the licence agree. The
// quiet scenario keeps Defend off and its licence Watch only.
describe("the local console's Defend demo agrees with itself", { timeout: 60_000 }, () => {
  const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

  it("verifies the demo deployment and shows the plans' kinds of action under its Defend licence", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() });
    const settings = text((await get(c, "alice", "/settings")).body);
    const defendSettings = settings.slice(
      settings.indexOf("Defend deployment"),
      settings.indexOf("Defend deployment") + 350,
    );
    expect(settings, defendSettings).toMatch(/Defend deployment verified.*Verifier self-check at/);
    expect(settings).not.toContain(DEFEND_WORDS.on);
    expect(settings).toContain(DEFEND_WORDS.classes("identities, containment and exposure"));
    expect(settings).not.toContain(DEFEND_WORDS.no_licence);
    expect(settings).toContain(
      "Watching and alerts and Defend, which contains an active case once an approver signs its plan",
    );
    expect(DEMO_DEFEND_CLASSES).toEqual(["identity", "contain", "exposure"]);
    const defend = text((await get(c, "alice", "/defend")).body);
    expect(defend).toContain("Defend deployment verified");
    const needs = text((await get(c, "alice", "/needs")).body);
    expect(needs).not.toMatch(/Watchdog/);
  });

  it("keeps Defend off, and the licence Watch only, in the quiet scenario", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const settings = text((await get(c, "alice", "/settings")).body);
    // The quiet scenario reads an absent deployment and separately explains licence eligibility.
    expect(settings).toMatch(/Defend is not deployed.*Install service read CloudFormation at/);
    expect(settings).not.toContain(DEFEND_WORDS.off);
    expect(settings).toContain(DEFEND_WORDS.no_licence);
    // This line's subject changed: with no Defend licence, /defend says Defend is locked and how to unlock it.
    expect(text((await get(c, "alice", "/defend")).body)).toContain(DEFEND_ACCESS_WORDS.title);
    // An install without Defend has no Defend stacks, and Install prices it so.
    const install = text(await installPage(c, "alice", "/install/reference/footprint"));
    expect(install).toContain("Excludes Defend.");
    expect(install).not.toContain("Includes Defend.");
    const attack = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    expect(text(await installPage(attack, "alice", "/install/reference/footprint"))).toContain("Includes Defend.");
  });
});

// The demo carries a licence, minted with the fixture licence key the kernel tests use and trusted only inside this
// harness, so louder and quieter changes can be signed and Settings › Licence shows a plan.
describe("the local console's demo licence", { timeout: 60_000 }, () => {
  async function sign(c: LocalConsole, key: string, change: Record<string, string>) {
    // A row inside a fold changes on its own page; the page carries the same form.
    const settings = await get(c, "alice", `/settings/change/${key}`);
    const fields = { ...formFor(settings.body, key), ...change };
    const draft = await post(c, "alice", "/authority/policy.change/draft", fields);
    expect(draft.status, (/<main[\s\S]*?<\/main>/.exec(draft.body)?.[0] ?? "").replace(/<[^>]+>/g, " ")).toBe(200);
    const m = /href="\/__local\/warrant#([A-Za-z0-9_-]+)"/.exec(draft.body);
    expect(m).not.toBeNull();
    const decided = await post(c, "alice", "/__local/warrant", { handoff: m?.[1] ?? "" });
    expect(decided.body).toContain("The ledger writer wrote this decision at position");
  }

  it("shows the plan in Settings › Licence, and the kernel admits a louder and a quieter change", async () => {
    const c = await localConsole({});
    const settings = await get(c, "alice", "/settings");
    const licence = /<section class="settings-section card" id="licence">([\s\S]*?)<\/section>/.exec(
      settings.body,
    )?.[1];
    expect(licence).toContain("Watch");
    expect(licence).not.toContain(LICENCE_WORDS.none);
    expect(licence).not.toContain(LICENCE_WORDS.not_read);
    const authority = c.harness.deps.authority;
    expect((await authority?.fold())?.license.state).toBe("valid");

    // Louder: the digest takes medium findings too. Quieter: a new check stays silent a day longer, ending in a month.
    const seeded = ((await authority?.fold())?.decisions ?? []).filter((d) => d.kind === "policy.change").length;
    await sign(c, "digest.min_severity", { op: "set", v: '"medium"', note: "Louder for the demo." });
    await sign(c, "rules.shadow_days", { op: "set", v: "8", expires: "2026-11-30", note: "Quieter for the demo." });
    const state = await authority?.fold();
    const changes = (state?.decisions ?? []).filter((d) => d.kind === "policy.change");
    expect(changes.length - seeded).toBe(2);
    for (const d of changes) expect(["pending", "locked", "applied"], d.failed ?? d.status).toContain(d.status);
  });
});

// the fixture licence key is trusted by the harness and nowhere else. No production entry (the CLI and every function
// bundle) reaches test code, a fixture, this tools/ tree or a file holding the key, and the shipped key list does not
// hold it.
describe("the fixture licence key stays out of production", () => {
  const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const KEY = TEST_LICENSE_KEY_FILE[0] as { kid: string; public_key: string };
  const IMPORT =
    /(?:^|[\n;])\s*(?:import|export)(\s+type\b)?[^"'`;]*?from\s*["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)|(?:^|\n)\s*import\s*["']([^"']+)["']/g;

  function closure(entries: readonly string[]): Set<string> {
    const seen = new Set<string>();
    const todo = entries.map((e) => resolve(ROOT, e));
    while (todo.length > 0) {
      const file = todo.pop() as string;
      if (seen.has(file)) continue;
      seen.add(file);
      if (!file.endsWith(".ts")) continue;
      for (const m of readFileSync(file, "utf8").matchAll(IMPORT)) {
        if (m[1] !== undefined) continue;
        const spec = m[2] ?? m[3] ?? m[4] ?? "";
        if (!spec.startsWith(".")) continue;
        const target = resolve(dirname(file), spec);
        const ts = target.replace(/\.js$/, ".ts");
        todo.push(existsSync(ts) ? ts : target);
      }
    }
    return seen;
  }

  /** The files the setup build emits: everything under src/setup but tests and fixtures (tsconfig.setup.json). */
  function setupTree(): string[] {
    return readdirSync(join(ROOT, "src/setup"), { recursive: true, encoding: "utf8" })
      .map((f) => `src/setup/${f.split(sep).join("/")}`)
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.includes("/__fixtures__/"))
      .sort();
  }

  it("is reachable from no production entry", () => {
    // The setup image is a production entry too: tsconfig.setup.json emits every non-test file under src/setup (its
    // entry src/setup/main.ts among them) into /opt/wardensec, so each of them is walked.
    const setup = setupTree();
    expect(setup).toContain("src/setup/main.ts");
    const entries = ["src/main.ts", ...Object.values(FUNCTION_ENTRIES).map((e) => e.entry), ...setup];
    const files = [...closure(entries)].map((f) => relative(ROOT, f));
    expect(files).toContain("src/authority/kernel/licstate.ts");
    expect(files).toContain("src/setup/main.ts");
    // src/testing/rng.ts is the one test-tree file production reaches: the self-play corpus replays with the seeds the
    // build scored it with. It is a seeded number source and holds no key; the check below proves it.
    expect(
      files.filter(
        (f) =>
          f !== "src/testing/rng.ts" &&
          (/(^|\/)(__fixtures__|testing|tools)\/|\.test\.ts$/.test(f) || f.startsWith("tools/")),
      ),
    ).toEqual([]);
    const holding = files.filter((f) => {
      const text = readFileSync(join(ROOT, f), "utf8");
      return text.includes(KEY.public_key) || text.includes(KEY.kid);
    });
    expect(holding).toEqual([]);
  });

  it("is not in the key list a release ships", () => {
    const shipped = readFileSync(join(ROOT, "src/authority/kernel/data/license-keys.json"), "utf8");
    expect(shipped).not.toContain(KEY.public_key);
    expect(shipped).not.toContain(KEY.kid);
  });
});

// the founder's demo walk, as a test. Every page on the rail answers in the attack scenario, for a keeper and a viewer,
// with an h1, no disclosure inside a disclosure, and nothing raw (JSON, a key: value dump, a <pre>) above the fold of
// one Details; and every page that left the rail still answers.
describe("the local console's rail walk", { timeout: 60_000 }, () => {
  it("answers every rail page in the attack scenario with no raw dump and in plain words", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    expect(RAIL.length).toBe(6);
    // Walk the rail and the original addresses reached through its tabs or a case.
    const drawn = [
      ...RAIL.map((row) => row.href),
      "/overview",
      "/findings",
      "/vulnerabilities",
      "/chat",
      "/ledger",
      "/install",
      "/rules",
      "/agents",
    ];
    expect((await get(c, "alice", "/proof")).status).toBe(404);
    for (const who of ["alice", "viewer"]) {
      for (const href of drawn) {
        const res = await get(c, who, href);
        expect(res.status, `${who} ${href}`).toBe(200);
        expect(dumpViolations(res.body), `${who} ${href}`).toEqual([]);
        const text = screenText(res.body);
        expect(remnantViolations(text), `${who} ${href}`).toEqual([]);
        expect(plainViolations(text, { keepers: 2 }), `${who} ${href}`).toEqual([]);
      }
    }
    for (const path of ["/passkeys"]) {
      expect((await get(c, "alice", path)).status, path).toBe(200);
    }
    // Coverage and Clusters are Settings › Watching now;: Health and Footprint are sections of Install; the decisions
    // screen is the Ledger's Earlier decisions.
    for (const path of ["/coverage", "/clusters", "/health", "/footprint", "/decisions"]) {
      expect((await get(c, "alice", path)).status, path).toBe(301);
    }
    // the Keepers page is Settings › People now.
    expect((await get(c, "alice", "/keepers")).status).toBe(301);
  });
});

// In the attack scenario Now shows the Proactive panel, Install and Defend carry
// their cards. The way to a standing order is night watch on Settings › Defend, never from a case.
describe("the local console surfaces Footprint and Standing orders", { timeout: 60_000 }, () => {
  it("shows the Proactive panel, both cards, and no case-started standing order", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const now = (await get(c, "alice", "/")).body;
    expect(now).toContain('data-sect="proactive"');
    expect(now).not.toContain("Vulnerabilities: 3 to fix now");
    expect(screenText((await get(c, "alice", "/vulnerabilities")).body)).toContain("3 fix now");
    expect(await installPage(c, "alice", "/install/reference/footprint")).toContain("What Warden runs in your account");
    const defend = (await get(c, "alice", "/defend")).body;
    expect(defend).toContain("Standing orders");
    const cases = (await get(c, "alice", "/cases")).body;
    const href = /href="(\/c\/[0-9a-f]{64})"/.exec(cases)?.[1] ?? "";
    expect(href).not.toBe("");
    const page = (await get(c, "alice", href)).body;
    const id = href.slice(3);
    // The launch release issues only night watch, which no case starts, so a case offers no
    // standing-order link and the general form is not served. While the attack is open, Defend's page points to the
    // case and holds back its offer to start a new standing order.
    expect(page).not.toContain("/defend/orders/new");
    expect((await get(c, "alice", `/defend/orders/new?case=${id}`)).status).toBe(404);
    expect(defend).not.toContain('href="/settings#defend-order-issue"');
    expect(defend).toContain(`href="/c/${id}#response"`);
    expect((await get(c, "viewer", href)).body).not.toContain("/defend/orders/new");
  });
});

// the demo says what a healthy install says. Before this the rail foot read "Health not read." on every demo page,
// because the local console wired no health reader, and a case's tab and breadcrumb said "k/0f3a…".
// The board, the runs and the rules were written on the fixture day; the live scenario, the health record and the
// vulnerability reads were on the wall clock, so one page said the full scan was hours old and the next that it was
// weeks old. The public demo is exported from this harness, so every page must name the one time.
describe("the local console runs every page on one clock", { timeout: 60_000 }, () => {
  // On the fixture day (tests) and on a later wall clock (a person's browser, which counts "ago" from its own clock).
  it.each([
    ["the fixture day", undefined],
    ["a wall clock two months on", () => Date.parse("2026-11-12T14:45:00Z")],
  ])("names the board's full scan as today's on Now, the rail, Install and the live record, on %s", async (_, wall) => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" }, wall === undefined ? {} : { wall });
    const now = c.harness.clock.now.getTime();
    const board = await c.harness.state.getDashboardCurrent();
    const finished = Date.parse(board?.input.run.finished ?? "");
    expect(now - finished).toBeGreaterThanOrEqual(0);
    expect(now - finished).toBeLessThan(DAY_MS);
    const live = await c.harness.deps.live?.snapshot();
    expect(Math.abs(Date.parse(live?.at ?? "") - now)).toBeLessThan(60_000);
    for (const path of ["/", "/install", "/runs", "/agents"]) {
      const page = (await get(c, "alice", path)).body.replace(/<[^>]*>/g, " ");
      expect(page, path).not.toMatch(/\b\d+ days ago\b/);
    }
    // A row the newest scan calls new was first seen by it, and no suppression on the board has ended.
    const started = Date.parse(board?.input.run.started ?? "");
    for (const f of board?.input.findings ?? []) {
      if (f.state === "NEW") expect(started - Date.parse(f.first_seen), f.fid).toBeLessThan(DAY_MS);
      if (f.suppression !== undefined) expect(Date.parse(f.suppression.expires), f.fid).toBeGreaterThan(now);
    }
  });
});

// The public demo is exported from this harness: every page must tell one story of the same estate.
describe("the local console's pages agree with each other", { timeout: 120_000 }, () => {
  const words = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

  // Now and Install name the last change check; Runs listed none.
  it.each(["quiet", "suspected", "attack"])(
    "lists on Runs the change check Now names, in the %s scenario",
    async (name) => {
      const c = await localConsole({ WARDEN_LOCAL_SCENARIO: name });
      const live = await c.harness.deps.live?.snapshot();
      const last = live?.now.last_full_read_at ?? "";
      const runs = String((await get(c, "alice", "/runs")).body);
      const hourly = runs.slice(runs.indexOf('id="hourly"'));
      expect(hourly).not.toContain("No change check has finished yet");
      // The newest row is that check, and every row started after the full scan the board is from.
      const started = [...hourly.matchAll(/<tr data-run="([0-9A-Z]{26})">/g)].map((m) => m[1]);
      expect(started.length).toBeGreaterThan(0);
      const history = await c.harness.state.withProfile("log").getDashboardHistory();
      const newest = history?.runs.at(-1);
      expect(newest?.started).toBe(last);
      expect(started[0]).toBe(newest?.run_id);
      const board = await c.harness.state.getDashboardCurrent();
      for (const r of history?.runs ?? []) {
        expect(Date.parse(r.started)).toBeGreaterThan(Date.parse(board?.input.run.finished ?? ""));
      }
      // Its page is named as one.
      const page = String((await get(c, "alice", `/runs/${newest?.run_id}`)).body);
      expect(page).toMatch(/<h1>Change check of /);
    },
  );

  it("counts the attack case on Now, the live cases list and Cases as its page does, with a single action in force", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack-single" });
    const live = await c.harness.deps.live?.snapshot();
    const k = live?.cases.find((x) => x.status === "active_attack");
    expect(k).toBeDefined();
    const page = words(String((await get(c, "alice", `/c/${k?.case_id}`)).body));
    const want = /Contained (\d+ of \d+) /.exec(page)?.[1] ?? "none";
    expect(want).toMatch(/^1 of /);
    expect(page).toContain(`${want} contained (`);
    expect(words(String((await get(c, "alice", "/")).body))).toContain(`Contained ${want}`);
    expect(words(String((await get(c, "alice", "/now/live?page=cases")).body))).toContain(`Contained ${want}`);
    expect(words(String((await get(c, "alice", "/cases")).body))).toContain(`Contained ${want}`);
  });

  it("calls a finding open only once it is a day old: a row first seen by the newest scan is new", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const board = await c.harness.state.getDashboardCurrent();
    const started = Date.parse(board?.input.run.started ?? "");
    for (const f of board?.input.findings ?? []) {
      if (f.state === "NEW") continue;
      expect(started - Date.parse(f.first_seen), `${f.fid} ${f.state}`).toBeGreaterThanOrEqual(DAY_MS);
    }
  });

  it("lists in Settings and in the Ledger, signed, the sensitive buckets Now counts", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const now = words(String((await get(c, "alice", "/")).body));
    const of = Number(/object reads on \d+ of (\d+) sensitive buckets/i.exec(now)?.[1] ?? "0");
    expect(of).toBeGreaterThan(0);
    const settings = words(String((await get(c, "alice", "/settings")).body));
    const row = /Buckets that hold sensitive data (.*?) Signed by (\w+) on /.exec(settings);
    expect(row, "Settings names the buckets and who signed them").not.toBeNull();
    const listed = (row?.[1] ?? "").split(/, | and /).filter((b) => b.trim() !== "");
    expect(listed).toHaveLength(of);
    expect(row?.[2]).toBe("Alice");
    const ledger = words(String((await get(c, "alice", "/ledger")).body));
    for (const b of listed) expect(ledger, b).toContain(b.trim());
  });

  it("counts on Agents the routine alerts the newest run triaged", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const now = words(String((await get(c, "alice", "/")).body));
    const agents = words(String((await get(c, "alice", "/agents")).body));
    const cleared = /Cleared (\d+) routine alerts/.exec(agents)?.[1];
    const newest = /triage: (\d+) items/.exec(agents)?.[1];
    expect(cleared).toBeDefined();
    expect(cleared).toBe(newest);
    // The hunt's basis counts the accounts Now counts.
    // The full scan's read, in the read model's words on the scope line.
    const accounts = /Full scan [^.]* reads in (\d+) accounts/.exec(now)?.[1];
    expect(accounts).toBeDefined();
    expect(agents).toContain(`Checked ${accounts} accounts`);
  });

  // With Defend off nothing can be signed: Harden says to apply the fix yourself, so Needs you asks the same.
  it("asks for no signature on a Watch-only install's setup fix", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const live = await c.harness.deps.live?.snapshot();
    expect(live?.needs_you.filter((n) => n.kind === "sign_plan")).toEqual([]);
    const harden = live?.needs_you.find((n) => n.href.startsWith("/harden"));
    expect(harden?.kind).toBe("keeper_task");
    const now = words(String((await get(c, "alice", "/")).body));
    expect(now).not.toContain("Sign the proposal");
  });

  it("says the suspected case's reach was checked, as its feed says", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "suspected" });
    const live = await c.harness.deps.live?.snapshot();
    const said = (live?.activity ?? []).some((a) => sentenceText(a.what).startsWith("Checked what it can reach"));
    expect(said).toBe(true);
    expect(live?.cases[0]?.blast_radius.complete).toBe(true);
    const now = words(String((await get(c, "alice", "/")).body));
    expect(now).not.toContain("has not finished checking");
  });

  // Install names the console's sign-in by the word its own section uses, never the maker's "door".
  it("names the install service's reach in the words the Install page uses", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const install = words(await installPage(c, "alice", "/install/pieces"));
    expect(install).toContain("console sign-ins");
    expect(install).not.toMatch(/\bdoor sign-ins\b/i);
  });

  // The vulnerability rules' last result counts what the Vulnerabilities page lists.
  it("counts on Rules the vulnerabilities the Vulnerabilities page lists", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const vulns = words(String((await get(c, "alice", "/vulnerabilities")).body));
    const n = (re: RegExp) => Number(re.exec(vulns)?.[1] ?? "0");
    const fixNow = n(/(\d+) fix now/);
    const lower = n(/(\d+) this week/) + n(/(\d+) to plan/) + n(/([\d,]+) lower-priority/);
    expect(fixNow).toBeGreaterThan(0);
    const row = (id: string) => listedRuleRow(id, (path) => get(c, "alice", path));
    expect(words(await row("V-047"))).toContain(`${fixNow} open`);
    expect(words(await row("V-046"))).toContain(`${lower} open`);
  });
});

describe("the local console's live-event rules agree with the attack", { timeout: 60_000 }, () => {
  it("counts the keys and identities the attack made against the rules that catch them", async () => {
    let t = 0;
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() + t });
    t = 400_000;
    const row = (id: string) => listedRuleRow(id, (path) => get(c, "alice", path));
    for (const id of ["LR-03", "LR-04"]) {
      expect(await row(id), id).toMatch(/aria-label="[1-9]\d* new in 30 days"/);
    }
    // A rule the attack's records do not set off stays quiet.
    expect(await row("LR-09")).toContain('aria-label="0 new in 30 days"');
  });
});

describe("the local console's rail health and case titles", { timeout: 60_000 }, () => {
  it("reads a healthy install on the rail in the attack scenario, with Defend as the kernel holds it", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    for (const path of ["/", "/cases", "/findings", "/install"]) {
      const page = (await get(c, "alice", path)).body;
      expect(page, path).toContain(">Under attack</a>");
      // The scan's age is said once, on the rail's summary line; a healthy fold adds no second status sentence.
      expect(page, path).toMatch(/<span class="rail-scan" data-rail-scan>· full scan <span data-ago/);
      expect(page, path).not.toContain('<span class="health-line">');
      expect(page.match(/full scan <span data-ago/g), path).toHaveLength(1);
      expect(page, path).not.toContain("· scanned ");
      expect(page, path).not.toContain(HEALTH_NOT_READ);
    }
    const read = await c.harness.deps.health?.();
    expect(validHealth(read ?? null)).not.toBeNull();
    expect(read?.defend_on).toBe(true);
    expect(healthChrome(read ?? null).healthHeadline).toMatch(
      /^Watching your accounts · Warden's install checks pass · full scan /,
    );
    const quiet = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    expect((await quiet.harness.deps.health?.())?.defend_on).toBe(false);
  });

  it("titles a case page by the case's headline in the tab, and by its name and short id in the breadcrumb", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const snap = await c.harness.deps.live?.snapshot();
    const k = snap?.cases[0];
    expect(k).toBeDefined();
    if (k === undefined) return;
    // One title for the case: the tab, the breadcrumb and the H1 all say the attack's short headline.
    const words = caseTitle(k);
    expect(words).toBe(sentenceText(caseHeadline(k)));
    const page = (await get(c, "alice", `/c/${k.case_id}`)).body;
    expect(page).toContain(`<title>${escHtml(words)} · Warden AI</title>`);
    expect(unchip(page)).toContain(
      `<span class="crumb"><a href="/cases">Cases</a><span class="sep">›</span><span data-case-crumb-name>${escHtml(words)}</span> <span class="muted mono">${k.case_id.slice(0, 8)}</span></span>`,
    );
    const origin = k.actors.find((a) => a.role_in_case === "origin")?.kind ?? null;
    expect(unchip(page)).toContain(`<h1>${escHtml(NOW_ATTACK_WORDS.headline(origin, originKeyEnd(k.actors)))}</h1>`);
    expect(page).not.toContain(`<title>Case k/`);
  });
});

// the local attack scenario carries a vulnerability set with a finding in every band, an answer of every kind, and the
// fictional same-day item labelled wherever it is shown. Every page the set reaches is the console's own.
describe("the local console carries the demo's vulnerability set", { timeout: 120_000 }, () => {
  it("draws the bands, the fictional item's label, and answers 200 for every page the set reaches, for an approver and a viewer", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const page = screenText((await get(c, "alice", "/vulnerabilities")).body);
    expect(page).toContain("3 fix now");
    expect(page).toContain("WD-DEMO-0001 fictional");
    expect(c.vulnPaths.length).toBeGreaterThan(50);
    for (const who of ["alice", "viewer"]) {
      for (const path of c.vulnPaths) {
        const res = await get(c, who, path);
        expect(res.status, `${who} ${path}`).toBe(200);
        expect(dumpViolations(res.body), `${who} ${path}`).toEqual([]);
      }
    }
  });

  it("the page speaks plain words and holds nothing outside the fixture environment", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    for (const path of ["/vulnerabilities", "/vulnerabilities/a/WD-DEMO-0001", "/vulnerabilities/where"]) {
      const text = screenText((await get(c, "alice", path)).body);
      expect(plainViolations(text, { keepers: 1 }), path).toEqual([]);
      expect(remnantViolations(text), path).toEqual([]);
    }
  });
});

// The recording the public demo is exported from (WS5): the attack timed so the plan is ready inside the detect-to-plan
// promise after the leaked key's first call, in a watched account of the one demo estate, in plain words, with each
// count from the snapshot it is drawn from.
describe("the recorded attack scenario", { timeout: 180_000 }, () => {
  interface Snap {
    now: { state: string; headline: unknown };
    cases: {
      case_id: string;
      status: string;
      headline: unknown;
      still_exposed: unknown[];
      timeline: { at: string; sentence: unknown }[];
      evidence: { at: string; name: string; fields: { field: string; value: unknown }[] }[];
      actors: { account: string | null; value: unknown; kind: string }[];
    }[];
    plans: { plan_id: string; case_id: string; execution: { state: string }; plan: { steps: unknown[] } }[];
    activity: { what: unknown }[];
    needs_you: { case_id: string | null }[];
    agent: { why: string; models: { role: string; model: string }[] };
  }
  const words = (v: unknown): string => sentenceText(v as Parameters<typeof sentenceText>[0]);
  async function at() {
    const clock = { t: 0 };
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() + clock.t * 1000 });
    const snap = async (t: number): Promise<Snap> => {
      clock.t = t;
      return (await c.harness.deps.live?.snapshot()) as unknown as Snap;
    };
    return { c, clock, snap };
  }

  it("opens the drafted response from the case in one click", async () => {
    const { c, snap } = await at();
    const plan = (await snap(PLAN_READY_S + 5)).plans[0];
    if (plan === undefined) throw new Error("The demo case has no draft");
    const page = (await get(c, "alice", `/c/${plan.case_id}`)).body;
    const primary = [...page.matchAll(/class="button primary" href="([^"]+)"/g)].map((link) => link[1]);
    const href = `/defend/plans/${plan.plan_id}/sign`;
    expect(primary).toContain(href);
    expect(page).not.toContain('href="#actors">Contain manually</a>');
    expect((await get(c, "alice", href)).status).toBeLessThan(400);
  });

  it("is quiet before the first call, opens the case after it, and has the plan ready inside the promise", async () => {
    const { snap } = await at();
    // The lane hands the first call on 8 s after AWS logs it; from there the plan is ready within the 90 s promise.
    expect(PLAN_READY_S - FIRST_CALL_S).toBe(80);
    expect(PLAN_READY_S - (FIRST_CALL_S + 8)).toBeLessThanOrEqual(DETECT_TO_PLAN_PROMISE_S);
    const before = await snap(FIRST_CALL_S - 20);
    expect(before.cases).toEqual([]);
    expect(before.now.state).toBe("watching");
    expect((await snap(CASE_OPEN_S - 1)).cases).toEqual([]);
    const opened = await snap(CASE_OPEN_S);
    expect(opened.cases.length).toBe(1);
    expect(opened.cases[0]?.timeline[0]?.at).toBe(
      new Date(NOW.getTime() + FIRST_CALL_S * 1000).toISOString().replace(".000Z", "Z"),
    );
    expect((await snap(PLAN_READY_S - 1)).plans).toEqual([]);
    expect((await snap(PLAN_READY_S)).plans[0]?.execution.state).toBe("drafted");
  });

  it("counts what the attacker made in one snapshot, in words a buyer reads, never 'minted' or 'swarm'", async () => {
    const { c, snap } = await at();
    const s = await snap(PLAN_READY_S);
    const k = s.cases[0];
    expect(words(k?.headline)).toBe(
      "A leaked CI key of ‹ci-deploy-bot› is being used to break in; it has created 6 things so far.",
    );
    // The tab title is the case's one title, the attack's short headline.
    expect(caseTitle(k as never)).toBe(words(caseHeadline(k as never)));
    // The recording's own words: the headline, the case's timeline and story, the agent's activity.
    const k2 = k as unknown as { narrative: { sentence: unknown }[]; swarm: { coordination: unknown[] } };
    const all = [
      words(k?.headline),
      ...(k?.timeline ?? []).map((x) => words(x.sentence)),
      ...k2.narrative.map((x) => words(x.sentence)),
      ...k2.swarm.coordination.map(words),
      ...s.activity.map((a) => words(a.what)),
    ].join("\n");
    expect(all).not.toMatch(/\bminted\b|\bswarm\b|accounts and machines|accounts, keys and machines/i);
    expect(all).toContain("a user the attacker created");
    // The case page counts what was made, kind by kind, from the same snapshot.
    const page = screenText((await get(c, "alice", `/c/${k?.case_id}`)).body);
    expect(page).toContain("Tracked beside the starting points: 2 users · 2 keys · 1 function · 1 machine.");
    // no API version suffix in a sentence (the record keeps CloudTrail's own event name).
    expect(
      [...(k?.timeline ?? []).map((x) => words(x.sentence)), ...s.activity.map((a) => words(a.what))].join("\n"),
    ).not.toMatch(/[A-Za-z]20[0-9]{6}\b/);
  });

  it("records each call with its own service's host, in the order AWS logged them, from a watched account with an alias", async () => {
    const { c, snap } = await at();
    const k = (await snap(120)).cases[0];
    const hosts = Object.fromEntries(
      (k?.evidence ?? [])
        .filter((e) => e.fields.some((f) => f.field === "tlsDetails.clientProvidedHostHeader"))
        // A host is shown defanged ("[.]") wherever an estate value is drawn.
        .map((e) => [
          e.name,
          words([e.fields.find((f) => f.field === "tlsDetails.clientProvidedHostHeader")?.value]).replaceAll(
            "[.]",
            ".",
          ),
        ]),
    );
    expect(hosts).toMatchObject({
      GetCallerIdentity: "‹sts.amazonaws.com›",
      CreateUser: "‹iam.amazonaws.com›",
      CreateFunction20150331: "‹lambda.us-east-1.amazonaws.com›",
      RunInstances: "‹ec2.us-east-1.amazonaws.com›",
    });
    const times = (k?.evidence ?? []).map((e) => e.at);
    expect(times).toEqual([...times].sort());
    // W41: the attack's account is one the estate watches, with its alias; key ids end like real keys.
    const accounts = new Set((k?.actors ?? []).map((a) => a.account).filter((a) => a !== null));
    expect([...accounts]).toEqual(["123456789012"]);
    const settings = screenText((await get(c, "alice", "/settings")).body);
    expect(settings).toContain("prod-acct");
    for (const a of (k?.actors ?? []).filter((x) => x.kind === "access_key")) {
      expect(words([a.value]).slice(-5, -1)).not.toMatch(/EXAMPLE|SWARM|000/);
    }
  });

  it("names one model per role that has one, the release's own, and shows hunt off while it runs rules-only (W07)", async () => {
    const { c, snap } = await at();
    const agent = (await snap(0)).agent;
    expect(agent.why).toMatch(/hunt runs rules-only/);
    // Each is the id the role calls from the hub's home region, as Settings names it: a model served there on demand by
    // its own id, one served only through a profile by the region's profile.
    const call = (role: "lead" | "triage" | "refuter") => roleCall(POLICY_DEFAULTS, role, DEMO_HUB.home_region);
    expect(Object.fromEntries(agent.models.map((m) => [m.role, m.model]))).toEqual({
      lead: call("lead"),
      triage: call("triage"),
      refuter: call("refuter"),
    });
    for (const m of agent.models) expect(agentModelChoices(m.role as AgentRole)).toContain(m.model);
    // The agents' record agrees: hunt has no model enabled yet (the signed choice stays on Settings).
    const agents = screenText((await get(c, "alice", "/agents")).body);
    expect(agents).toContain("Hunt Off");
  });

  it("says the contained case's things left from its Needs-you list, the same on the case and on Now", async () => {
    const { c, snap } = await at();
    const plan = (await snap(PLAN_READY_S + 5)).plans[0];
    const page = (await get(c, "alice", `/defend/plans/${plan?.plan_id}`)).body;
    const fragment = /\/__local\/warrant#([A-Za-z0-9_-]+)/.exec(page)?.[1] ?? "";
    const signed = await c.serve({
      method: "POST",
      url: "/__local/warrant",
      headers: as("alice"),
      body: new URLSearchParams({ handoff: fragment }).toString(),
    });
    expect(signed.status).toBeLessThan(400);
    const after = await snap(PLAN_READY_S + 5 + 120);
    const k = after.cases[0];
    expect(k?.status).toBe("contained");
    // What is left is the Needs-you list for the case, the same count the nav badge shows.
    const left = after.needs_you.filter((n) => n.case_id === k?.case_id).length;
    expect(left).toBeGreaterThan(0);
    expect(words(k?.headline)).toContain(`${left} ${left === 1 ? "thing" : "things"} left for you`);
    expect(words(after.now.headline)).toContain(`${left} ${left === 1 ? "thing" : "things"} left for you`);
    // The signed run's timing is in Defend; the case and any follow-up stay available from Home.
    const home = (await get(c, "alice", "/")).body;
    const defend = (await get(c, "alice", "/defend")).body;
    expect(defend).toContain(`Promise: 95th percentile at most ${DETECT_TO_PLAN_PROMISE_S} s; met.`);
    expect(defend).not.toContain("over the promise");
    // What is left needs the person, so Home counts it and never says quiet.
    expect(home).toMatch(/<h1>\d+ things? needs? you\.<\/h1>/);
    expect(home).toContain(`${left} ${left === 1 ? "thing" : "things"} left for you`);
    // After containment the attacker's reach never grows: the second instance was refused, so the signing key stays
    // out of reach on every page.
    const later = await snap(PLAN_READY_S + 300);
    const story = JSON.stringify(later.cases[0]);
    expect(story).not.toContain("signing key");
    expect(story).not.toContain("signing_key");
    expect(words(later.now.headline)).not.toContain("signing key");
  });
});

// The demo's install reads as a healthy one: every reader a running
// install has is wired to what that install would find, so no page shows a placeholder digest, a missing inventory or a
// degraded baseline run.
describe("the recorded install is healthy", { timeout: 180_000 }, () => {
  it("counts the footprint from the inventory, adopts a real-shaped release, and plans the uninstall", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    // No Install page shows a placeholder.
    const pages = await Promise.all(
      INSTALL_PAGES.map(async (path) => [path, await installPage(c, "alice", path)] as const),
    );
    for (const placeholder of [
      "a".repeat(16),
      "b".repeat(16),
      "No full scan has counted every resource yet",
      "could not read the install inventory",
      "could not read how this install is set up",
      "Warden has no setup record to show.",
      "The keys behind the running release were not given",
      "This console cannot ask the checks function",
      "has not reported anyone's sign-in",
    ]) {
      for (const [path, body] of pages) expect(screenText(body), `${path}: ${placeholder}`).not.toContain(placeholder);
    }
    // The adopted release and the running one are the same, by real-shaped digests, on Version.
    const version = await installPage(c, "alice", "/install/reference/version");
    expect(version.split(DEMO_RELEASE.release_sha256).length - 1).toBeGreaterThanOrEqual(2);
    expect(version.split(DEMO_RELEASE.kernel_sha256).length - 1).toBeGreaterThanOrEqual(2);
    const inventory = parseInventory(await c.harness.deps.footprint?.());
    if (!inventory) throw new Error("Missing demo install inventory");
    const footprint = await installPage(c, "alice", "/install/reference/footprint");
    const lead = /data-cost-lead><b>\$([\d,]+\.\d{2}) a month for the install at list price<\/b>/.exec(footprint);
    expect(lead?.[1]?.replaceAll(",", "")).toBe(inventory.totals.usd_month_fixed.toFixed(2));
    // The checks function answers each guided step.
    const checked = await c.serve({
      method: "POST",
      url: "/install/check/bedrock_access",
      headers: as("alice"),
      body: new URLSearchParams(
        formFor2(await get(c, "alice", "/install/reference/checks"), "/install/check/bedrock_access"),
      ).toString(),
    });
    expect(checked.status).toBe(200);
    expect(screenText(String(checked.body))).toContain(DEMO_MODELS.lead);
  });

  it("reads a clean full scan as the baseline, the agents' record, and 30 days of contain records", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const overview = screenText((await get(c, "alice", "/overview")).body);
    expect(overview).not.toMatch(/LLM_UNAVAILABLE|PARTIAL|partial/);
    const agents = screenText((await get(c, "alice", "/agents")).body);
    expect(agents).not.toContain("No agent run has finished yet");
    for (const r of ["lead", "triage", "refuter"] as const) expect(agents).toContain(DEMO_MODELS[r]);
    const defend = screenText((await get(c, "alice", "/defend")).body);
    expect(defend).toContain("Time to contain, last 30 days");
    // Before the visitor signs, the only contain records are practice runs: no case on Cases stands behind a figure,
    // so the window says no plan ran and names the drills apart.
    expect(defend).toContain("No response plan recorded in the last 30 days. This card counts response plans only.");
    expect(defend).toMatch(/[0-9]+ test runs not counted\./);
    const settings = screenText((await get(c, "alice", "/settings")).body);
    expect(settings).not.toContain("What Defend holds now could not be read.");
  });
});

// One estate: the board, Settings, Now and Runs count the same four accounts, every finding sits in
// one of them, and the open count is one number everywhere.
describe("the recording's one environment", { timeout: 180_000 }, () => {
  it("counts the same four accounts on Settings, Now and Runs, each read by the last full scan", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const settings = screenText((await get(c, "alice", "/settings")).body);
    // The full scan's read, in the read model's one sentence: the same accounts, regions and clusters on all three.
    const read = "of its reads in 4 accounts, 17 regions and 3 clusters";
    expect(settings).toContain(read);
    for (const a of DEMO_ESTATE_ACCOUNTS) expect(settings).toContain(`${a.alias} ${a.id}`);
    expect(settings).not.toMatch(/Not seen by the last full scan|read did not complete/);
    expect(screenText((await get(c, "alice", "/")).body)).toContain(read);
    expect(screenText((await get(c, "alice", "/runs")).body)).toContain(read);
  });

  it("builds every finding from the catalog with its rule's guidance, on a named resource in a watched account", () => {
    const board = demoEstateBoard();
    const catalog = new Map(loadCatalog().rules.map((r) => [r.id, r]));
    const accounts = new Set(DEMO_ESTATE_ACCOUNTS.map((a) => a.id));
    expect(board.input.findings.length).toBe(120);
    expect(board.input.findings.filter((f) => f.severity === "critical").length).toBe(10);
    for (const f of board.input.findings) {
      const rule = catalog.get(f.rule_id);
      expect(rule?.pack, f.rule_id).toBe("core");
      // The rule's own guidance, as the renderer would give it, so the finding's page never says it has none.
      const copy = CHECK_COPY[`${f.rule_id}::${f.title}`];
      expect(copy?.what ?? copy?.why ?? copy?.fix, f.title).toBeTruthy();
      expect([f.what, f.why, f.fix]).toEqual([copy?.what, copy?.why, copy?.fix]);
      expect(accounts.has(f.account.id), f.fid).toBe(true);
      expect(f.account.alias).toBeTruthy();
      expect(JSON.stringify(f)).not.toMatch(/generated-workload|synthetic|<on /);
    }
    expect(new Set(board.input.findings.map((f) => f.fid)).size).toBe(120);
  });

  it("says one open count on Overview, Findings, Runs and the rule that holds the findings", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const open = demoEstateBoard().input.findings.filter((f) =>
      ["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"].includes(f.state),
    );
    const crit = open.filter((f) => f.severity === "critical").length;
    const high = open.filter((f) => f.severity === "high").length;
    expect(screenText((await get(c, "alice", "/overview")).body)).toContain(
      `${open.length} findings are open: ${crit} critical and ${high} high.`,
    );
    const findings = screenText((await get(c, "alice", "/findings")).body);
    expect(findings).toContain(`${open.length} open ·`);
    expect(findings).toContain("120 findings · full scan");
    expect(findings).toContain(`${120 - open.length} not open`);
    expect(findings).toContain("0 new since the full scan");
    expect(screenText((await get(c, "alice", "/runs")).body)).toContain(`${crit} critical, ${high} high`);
    const v015 = open.filter((f) => f.rule_id === "V-015").length;
    expect(screenText((await get(c, "alice", "/rules")).body)).toMatch(
      new RegExp(`06:00 UTC: (?:Nothing new|[0-9]+ new), ${v015} open`),
    );
  });
});

/** The hidden fields of the page's form posting to `action`, as a browser would post them. */
function formFor2(page: { body: string }, action: string): Record<string, string> {
  const form = new RegExp(`<form method="post" action="${action.replaceAll("/", "\\/")}"[\\s\\S]*?</form>`).exec(
    page.body,
  )?.[0];
  if (form === undefined) throw new Error(`no form for ${action}`);
  const fields: Record<string, string> = {};
  for (const m of form.matchAll(/<input type="hidden" name="([a-z_]+)" value="([^"]*)">/g)) {
    fields[m[1] as string] = (m[2] as string).replace(/&quot;/g, '"').replace(/&amp;/g, "&");
  }
  return fields;
}

describe("the recording reads the same everywhere", { timeout: 180_000 }, () => {
  interface Snap {
    at: string;
    cases: { case_id: string; status: string; object_reads_checked: boolean }[];
    plans: { plan_id: string; plan_sha256: string; execution: { state: string } }[];
    needs_you: { why: unknown }[];
  }
  async function at() {
    const clock = { t: 0 };
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() + clock.t * 1000 });
    const snap = async (t: number): Promise<Snap> => {
      clock.t = t;
      return (await c.harness.deps.live?.snapshot()) as unknown as Snap;
    };
    return { c, snap };
  }
  const sign = async (c: LocalConsole, planId: string) => {
    const page = (await get(c, "alice", `/defend/plans/${planId}`)).body;
    const fragment = /\/__local\/warrant#([A-Za-z0-9_-]+)/.exec(page)?.[1] ?? "";
    const signed = await c.serve({
      method: "POST",
      url: "/__local/warrant",
      headers: as("alice"),
      body: new URLSearchParams({ handoff: fragment }).toString(),
    });
    expect(signed.status).toBeLessThan(400);
  };

  it("reads a plan's history in full, before and after it is signed", async () => {
    const { c, snap } = await at();
    const plan = (await snap(PLAN_READY_S)).plans[0];
    expect(plan).toBeDefined();
    const before = screenText((await get(c, "alice", `/defend/plans/${plan?.plan_id}`)).body);
    expect(before).not.toContain("could not be read");
    await sign(c, plan?.plan_id ?? "");
    await snap(PLAN_READY_S + 40);
    const after = screenText((await get(c, "alice", `/defend/plans/${plan?.plan_id}`)).body);
    expect(after).not.toContain("could not be read");
    expect(screenText((await get(c, "alice", "/defend")).body)).toMatch(/Response plan: \d+ steps in force/);
  });

  it("gives every plan of the recording check words with no word twice, signed or not", async () => {
    const { c, snap } = await at();
    const hashes = new Set<string>();
    for (let t = PLAN_READY_S; t <= 900; t += 5) for (const p of (await snap(t)).plans) hashes.add(p.plan_sha256);
    const first = (await snap(PLAN_READY_S)).plans[0];
    await sign(c, first?.plan_id ?? "");
    for (let t = PLAN_READY_S; t <= PLAN_READY_S + 300; t += 5)
      for (const p of (await snap(t)).plans) hashes.add(p.plan_sha256);
    expect(hashes.size).toBeGreaterThan(2);
    for (const h of hashes) expect(distinctCheckWords(h), h).toBe(true);
  });

  it("plans only acts a hand executes, in every plan the recording shows, signed or not", async () => {
    // Both stages: the containment plan until it is signed, then the secure plan. The demo must not show Defend
    // doing something the release cannot do.
    const { c, snap } = await at();
    const seen = new Map<string, string[]>();
    const take = async (t: number): Promise<void> => {
      const s = (await snap(t)) as unknown as {
        plans: { plan_id: string; stage: string; plan: { steps: { act: string }[] } }[];
      };
      for (const p of s.plans) seen.set(p.plan_id, [p.stage, ...p.plan.steps.map((x) => x.act)]);
    };
    for (let t = PLAN_READY_S; t <= PLAN_READY_S + 60; t += 5) await take(t);
    const first = (await snap(PLAN_READY_S)).plans[0];
    await sign(c, first?.plan_id ?? "");
    for (let t = PLAN_READY_S; t <= 900; t += 5) await take(t);
    const stages = new Set([...seen.values()].map((v) => v[0]));
    expect([...stages].sort()).toEqual(["contain", "secure"]);
    for (const [id, [, ...acts]] of seen)
      for (const act of acts) expect(BUILT_ACTS.has(act as never), `${id} ${act}`).toBe(true);
  });

  it("plans only built acts in the suspected scenario's plans too", async () => {
    const clock = { t: 0 };
    const c = await localConsole(
      { WARDEN_LOCAL_SCENARIO: "suspected" },
      { wall: () => NOW.getTime() + clock.t * 1000 },
    );
    let count = 0;
    for (let t = 0; t <= 600; t += 10) {
      clock.t = t;
      const s = (await c.harness.deps.live?.snapshot()) as unknown as {
        plans: { plan: { steps: { act: string }[] } }[];
      };
      for (const p of s.plans)
        for (const x of p.plan.steps) {
          count++;
          expect(BUILT_ACTS.has(x.act as never), x.act).toBe(true);
        }
    }
    expect(count).toBeGreaterThan(0);
  });

  it("promises no moment while the plan is drafted", async () => {
    const { snap } = await at();
    for (const t of [CASE_OPEN_S, CASE_OPEN_S + 30, PLAN_READY_S - 1]) {
      const whys = (await snap(t)).needs_you.map((n) => sentenceText(n.why as Parameters<typeof sentenceText>[0]));
      expect(whys.length).toBeGreaterThan(0);
      for (const w of whys) expect(w).not.toMatch(/in seconds|within seconds/);
    }
  });

  it("says the reach and the reads the same way: data events are on for the bucket the keys can read", async () => {
    const { c, snap } = await at();
    const s = await snap(PLAN_READY_S);
    const k = s.cases[0];
    expect(k?.object_reads_checked).toBe(true);
    const page = screenText((await get(c, "alice", `/c/${k?.case_id}`)).body);
    expect(page).not.toContain(CASE_PAGE_WORDS.reads_unchecked);
    const coverage = screenText(await installPage(c, "alice", "/install/reference/footprint"));
    expect(coverage).toContain("On for prod-customer-exports only");
  });

  it("answers whether customer data is safe or stolen from the case's reads, never with 'safe'", async () => {
    const { snap } = await at();
    for (const t of [PLAN_READY_S, PLAN_READY_S + 200]) {
      const snapshot = (await snap(t)) as unknown as Parameters<typeof demoChatResponder.ask>[1]["snapshot"];
      for (const q of ["Is my customer data safe?", "Was anything stolen?"]) {
        const a = await demoChatResponder.ask(q, {
          snapshot,
          case_id: null,
          history: [],
          now: new Date(NOW.getTime() + t * 1000),
          keeper: "alice",
        });
        const text = a.answer.map((x) => sentenceText(x)).join(" ");
        expect(text, q).toContain("prod-customer-exports");
        expect(text, q).not.toMatch(/\bis safe\b|\bare safe\b/i);
        expect(a.could_not_check.length, q).toBeGreaterThan(0);
      }
    }
  });

  it("answers Block them with the plan once there is one", async () => {
    const { snap } = await at();
    const s = await snap(PLAN_READY_S);
    const a = await demoChatResponder.ask("Block them", {
      snapshot: s as unknown as Parameters<typeof demoChatResponder.ask>[1]["snapshot"],
      case_id: null,
      history: [],
      now: new Date(NOW.getTime() + PLAN_READY_S * 1000),
      keeper: "alice",
    });
    expect(a.plan_id).toBe(s.plans[0]?.plan_id);
  });
});

// The admin pages tell one story: what Install, Health, Runs, Agents, Assurance and Settings say about the same install
// is the same, because each reads it from one source.
describe("the admin pages agree with each other", { timeout: 180_000 }, () => {
  it("runs the release it adopted: nothing to adopt, and Bedrock's routed models are the allowed ones", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const install = screenText(await installPage(c, "alice", "/install/reference/version"));
    expect(install).toContain("launcher matches the ledger");
    expect(install).not.toContain("Adopt this release");
    expect(install).not.toContain("not yet approved in the ledger");
    const settings = screenText((await get(c, "alice", "/settings")).body);
    for (const role of ["triage", "hunt"] as const) {
      expect(settings).toContain(DEMO_MODELS[role]);
      expect(agentModelChoices(role)).toContain(DEMO_MODELS[role]);
    }
  });

  it("names every control on Settings for a screen reader, and every id once", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const html = (await get(c, "alice", "/settings")).body.replace(/<script\b[\s\S]*?<\/script>/g, "");
    const named = new Set([...html.matchAll(/<label[^>]*\bfor="([^"]+)"/g)].map((m) => m[1]));
    const labels = [...html.matchAll(/<label\b[^>]*>[\s\S]*?<\/label>/g)].map((l) => [
      l.index ?? 0,
      (l.index ?? 0) + l[0].length,
    ]);
    const unnamed = [...html.matchAll(/<(input|select|textarea)\b([^>]*)>/g)].filter((m) => {
      const attrs = m[2] ?? "";
      if (/type="(hidden|submit|button)"/.test(attrs) || /aria-label(ledby)?=/.test(attrs)) return false;
      const at = m.index ?? 0;
      if (labels.some(([from, to]) => at > (from as number) && at < (to as number))) return false;
      const id = /\bid="([^"]+)"/.exec(attrs)?.[1];
      return id === undefined || !named.has(id);
    });
    expect(unnamed.map((m) => (m[2] ?? "").slice(0, 80))).toEqual([]);
    const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
    expect(ids.length - new Set(ids).size).toBe(0);
  });

  it("tells one passkey story: Assurance reads the approvers' keys the ledger holds", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const state = await c.harness.deps.authority?.fold();
    const facts = state === undefined ? null : postureFactsOf(state);
    expect(facts?.keepers.map((k) => [k.name, k.key_class])).toEqual(
      DEMO_POSTURE_FACTS.keepers.map((k) => [k.name, k.key_class]),
    );
    const assurance = screenText((await get(c, "alice", "/assurance")).body);
    expect(assurance).toContain("Alice: passkey on one device.");
    expect(assurance).not.toContain("Alice: synced passkey");
    expect(assurance).not.toContain("Off, chosen at install");
    expect(assurance).not.toContain("The scanner shares nodes with your workloads");
  });

  it("names one run the same on Runs, Agents and Health, with the changes Health counts", async () => {
    // On the demo's clock, as the export drives it: the recording and the console name one day.
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() });
    const runs = (await get(c, "alice", "/runs")).body;
    const newest = /href="\/runs\/([0-9A-Z]{26})"/.exec(runs)?.[1] ?? "";
    expect(newest).not.toBe("");
    expect((await get(c, "alice", "/agents")).body).toContain(newest);
    // Health's newest full scan is the same run.
    expect(demoTelemetry(NOW.getTime())[0]?.run_id).toBe(newest);
    const page = screenText((await get(c, "alice", `/runs/${newest}`)).body);
    expect(page).not.toContain("No manifest");
    expect(page).not.toContain("llm:");
    const asked = /AI checks: (\d+) asked, (\d+) confirmed, (\d+) disputed and (\d+) undecided/.exec(page);
    expect(Number(asked?.[1])).toBe(Number(asked?.[2]) + Number(asked?.[3]) + Number(asked?.[4]));
    const counts = /(\d+) found, (\d+) changed, (\d+) reopened, (\d+) fixed/.exec(screenText(runs));
    const change = await c.harness.deps.estateChange?.("24h");
    const sum = (o: Readonly<Record<string, number>> | null | undefined) =>
      Object.values(o ?? {}).reduce((a, b) => a + b, 0);
    expect(sum(change?.opened)).toBe(Number(counts?.[1]));
    expect(sum(change?.reopened)).toBe(Number(counts?.[3]));
    expect(sum(change?.resolved)).toBe(Number(counts?.[4]));
  });

  it("says one AI ceiling while a case is open, the cap plus the reserve, and one account name", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const footprint = screenText(await installPage(c, "alice", "/install/reference/footprint"));
    const install = screenText(await installPage(c, "alice", "/install"));
    expect(footprint).toContain("While a case is open, up to $45.00 a day.");
    expect(install).toContain("Model spend on the day of the full scan of");
    expect(footprint).not.toMatch(/0 pods running/);
    expect(install).not.toMatch(/0 pods running/);
    const vulns = (await get(c, "alice", "/vulnerabilities")).body;
    expect(vulns).not.toContain("acct-prod");
    expect(vulns).toContain("prod-acct");
  });
});

// Install's status line and the finding page, read as a buyer reads them in every demo story.
describe("the local console's Install and finding pages say what Now says", { timeout: 120_000 }, () => {
  it("names what Warden cannot see at the top of Install, as Now does, and never says nothing limits it", async () => {
    for (const scenario of ["quiet", "suspected", "attack"]) {
      const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario });
      const body = String((await get(c, "alice", "/install")).body);
      const status = /<section[^>]*id="status"[^>]*>[\s\S]*?<\/section>/.exec(body)?.[0] ?? "";
      const top = screenText(status);
      expect(screenText(status.split("<details")[0] ?? ""), scenario).toContain(
        "Warden cannot see: object reads on 2 of 3 sensitive buckets",
      );
      expect(top, scenario).not.toContain("Nothing is limiting what Warden sees");
      expect(top, scenario).toContain("2 limits on what Warden sees: object reads on 2 of 3 sensitive buckets");
      expect(body, scenario).toContain('<a href="/#state">2 limits on what Warden sees</a>');
    }
  });

  it("says above the setup rows only what the rows show", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const body = String((await get(c, "alice", "/install")).body);
    const card = screenText(/<section class="card" id="assurance">[\s\S]*?<\/section>/.exec(body)?.[0] ?? "");
    expect(card).toContain("Each row says whether it still holds as signed;");
    expect(card).not.toMatch(/Each row says what someone would need/);
  });

  it("works every demo case with the second opinion Agents lists", async () => {
    for (const scenario of ["suspected", "attack"]) {
      const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario });
      const cases = (await get(c, "alice", "/cases")).body;
      const links = [...new Set([...cases.matchAll(/href="(\/c\/[^"#?]+)"/g)].map((m) => m[1] as string))];
      expect(links.length, scenario).toBeGreaterThan(0);
      for (const path of links) {
        const page = (await get(c, "alice", path)).body;
        expect(page, `${scenario} ${path}`).not.toContain("No second opinion is set up");
      }
    }
  });

  it("lists on Agents the same full scans Runs does, none of them after the clock, read before the day's scan", async () => {
    const wall = () => Date.parse("2026-11-13T01:15:00Z");
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" }, { wall });
    const agents = screenText((await get(c, "alice", "/agents")).body);
    expect(agents).not.toContain("Run of 13 Nov 2026");
    const newest = /Run of 12 Nov 2026, 06:00 UTC (01[0-9A-HJKMNP-TV-Z]{24})/.exec(agents)?.[1] ?? "";
    expect(newest).not.toBe("");
    const runs = (await get(c, "alice", "/runs")).body;
    expect(runs).toContain(newest);
  });

  it("speaks a buyer's words on Now, the case, Defend and Harden: no lineage, no minting, no double negative", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const cases = (await get(c, "alice", "/cases")).body;
    const path = /href="(\/c\/[0-9a-f]{64})"/.exec(cases)?.[1] ?? "";
    expect(path).not.toBe("");
    for (const p of ["/", path, "/defend", "/harden"]) {
      const words = screenText((await get(c, "alice", p)).body);
      expect(words, p).not.toMatch(/\blineage\b/i);
      expect(words, p).not.toMatch(/\bminted\b/);
      expect(words, p).not.toContain("Investigating the case.");
      expect(words, p).not.toContain("confirmed nothing against it");
    }
  });

  it("credits a rule with a case only when a finding of that rule is in the case", async () => {
    const usedIn = (body: string, rule: string): string => {
      const row = body.split("<tr>").find((r) => r.includes(`<code>${rule}</code>`)) ?? "";
      return screenText(row.slice(row.lastIndexOf("<td>")));
    };
    const suspected = await localConsole({ WARDEN_LOCAL_SCENARIO: "suspected" });
    const rules = (await get(suspected, "alice", "/rules")).body;
    // The suspected case is a role's pace and an unexplained creation: no scan finding of any rule is part of it.
    for (const rule of ["V-014", "V-015"]) expect(usedIn(rules, rule), rule).not.toMatch(/\bcase/);
    const attack = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const book = (await get(attack, "alice", "/rules")).body;
    // The leaked key's own user carries the case's findings; a bucket elsewhere does not.
    expect(usedIn(book, "V-004")).toContain("1 case");
    expect(usedIn(book, "V-010")).toContain("1 case");
    expect(usedIn(book, "V-015")).not.toMatch(/\bcase/);
  });

  it("names a case on Findings by its headline, never by its id", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" });
    const body = (await get(c, "alice", "/findings")).body;
    const id = /href="\/findings\?case=([0-9a-f]{64})"/.exec(body)?.[1] ?? "";
    expect(id).not.toBe("");
    expect(screenText(body)).not.toContain(id.slice(0, 8));
    expect(screenText(body)).toContain("in the case above");
  });

  it("prints no install step code on the pages a buyer reads", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    for (const path of ["/install", "/settings", "/recover"]) {
      const res = await get(c, "alice", path);
      expect(screenText(res.body).match(/\bA\d{2}[a-z]?\b/g), path).toBeNull();
    }
  });
});

// A new install's first minutes, served locally as a live install reads them: the first signature with Defend on, one
// full scan running that has written nothing but its start marker, the advisory fetch refused, nobody invited.
describe("the starting scenario", { timeout: 60_000 }, () => {
  it("is the first signature and the first full scan running, on the deployed console's readers", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "starting", WARDEN_LOCAL_STARTED_MIN: "6.5" });
    const at = c.harness.clock.now.getTime();
    const since = new Date(at - 390_000).toISOString().slice(11, 16);
    const now = screenText((await get(c, "alice", "/")).body);
    expect(now).toContain(
      `Warden is starting: its first full scan has been running since ${since} UTC, for 6 min 30 s.`,
    );
    expect(now).toContain("Nothing is read in full yet");
    expect(now).toContain("First scan running");
    const runs = screenText((await get(c, "alice", "/runs")).body);
    expect(runs).toContain("Running. What it finds and what it sends are written here when it ends.");
    expect(runs).not.toContain("Job");
    expect(runs).toContain("No change check has finished yet.");
    const settings = screenText((await get(c, "alice", "/settings")).body);
    expect(settings).toContain("Warden tried to fetch the advisory list once, at");
    expect(settings).toContain("With one approver, some changes wait before taking effect.");
    expect(settings).toContain("Nobody else reads the console.");
    expect(settings).toContain("License expires in 30 days");
    expect(screenText((await get(c, "alice", "/ledger")).body)).toContain("No record beyond your first signature.");
    expect(screenText((await get(c, "alice", "/findings")).body)).toContain(
      "Warden's first full scan has been running",
    );
    expect(screenText((await get(c, "alice", "/defend")).body)).toContain("Response plans signed today: 0 of 200.");
  });

  // Defend chosen in the first signature, its set-up step not run: every page that tells Defend's state agrees.
  it("with Defend chosen and not set up, Defend and Settings tell it alike and Now says nothing of it", async () => {
    const c = await localConsole({
      WARDEN_LOCAL_SCENARIO: "starting",
      WARDEN_LOCAL_STARTED_MIN: "6.5",
      WARDEN_LOCAL_DEFEND_READBACK: "0",
    });
    for (const path of ["/defend", "/defend/orders"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).toContain(`Defend ${DEFEND_CHOSEN_WORDS.head}`);
      expect(page, path).toContain(DEFEND_CHOSEN_WORDS.chosen);
      expect(page, path).toContain(DEFEND_CHOSEN_WORDS.not_set_up);
      expect(page, path).toContain(DEFEND_CHOSEN_WORDS.next);
      expect(page, path).not.toContain("Defend Off");
      expect(page, path).not.toContain("Defend is off");
    }
    const settings = screenText((await get(c, "alice", "/settings")).body);
    expect(settings).toContain(DEFEND_WORDS.not_yet);
    expect(settings).not.toContain(DEFEND_WORDS.off);
    // Now's starting band says nothing of Defend: neither on nor off.
    const now = screenText((await get(c, "alice", "/")).body);
    expect(now).not.toContain("Defend is off");
    expect(now).not.toContain("Defend is on");
    // Inverted: the readback recorded, Defend is on and no page says it was only chosen.
    const on = await localConsole({ WARDEN_LOCAL_SCENARIO: "starting", WARDEN_LOCAL_STARTED_MIN: "6.5" });
    const defend = screenText((await get(on, "alice", "/defend")).body);
    expect(defend).not.toContain(DEFEND_CHOSEN_WORDS.head);
    expect(defend).toContain("On. Defend is being set up");
  });

  // A scan that stopped before any full scan finished: the record state's own words (model/live-state.ts); the chat
  // names the same missing record in its own line.
  const NO_RECORD = RECORD_WORDS.no_scan;
  const NOT_QUIET = "That does not mean your accounts are quiet.";
  const noRecordOn = (path: string): string => (path === "/chat" ? CHAT_STATE_WORDS.no_record : NO_RECORD);
  // The header's state beside the clock: the live-head element, which ends with the clock.
  const head = (html: string) =>
    screenText(/<span class="livehead[^"]*" data-livehead>[\s\S]*?<\/time><\/span>/.exec(html)?.[0] ?? "");
  const starting = (wall?: () => number) =>
    localConsole(
      { WARDEN_LOCAL_SCENARIO: "starting", WARDEN_LOCAL_STARTED_MIN: "6.5" },
      wall === undefined ? {} : { wall },
    );

  it("says Starting in the header of every page that shows the header state, as Now does", async () => {
    const c = await starting();
    for (const path of ["/", "/posture", "/agents"]) {
      const top = head((await get(c, "alice", path)).body);
      expect(top, path).toContain("Starting");
      expect(top, path).not.toContain(RECORD_WORDS.no_scan_word);
    }
    // Inverted: the cluster says no Job is active, so the run stopped: Risks and Agents say no full scan has finished.
    c.harness.deps.kube = kubeStub(() => c.harness.clock.now);
    for (const path of ["/posture", "/agents"]) {
      const top = head((await get(c, "alice", path)).body);
      expect(top, path).toContain(RECORD_WORDS.no_scan_word);
      expect(top, path).not.toContain("Starting");
    }
  });

  it("says on Cases, Chat, Risks and Agents that the first scan is running and the page fills when it ends", async () => {
    const c = await starting();
    const since = new Date(c.harness.clock.now.getTime() - 390_000).toISOString().slice(11, 16);
    const said = `Warden's first full scan has been running since ${since} UTC. Nothing has been decided yet; this page fills in when the scan ends.`;
    for (const path of ["/cases", "/chat", "/posture", "/agents"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).toContain(said);
      expect(page, path).not.toContain(noRecordOn(path));
      expect(page, path).not.toContain(NOT_QUIET);
    }
    // Record-backed Chat offers questions while it identifies the missing scan.
    const chat = (await get(c, "alice", "/chat")).body;
    expect(chat).toContain('class="chat-form"');
    expect(chat).toContain("data-ask");
    expect((await get(c, "alice", "/")).body).not.toMatch(
      /Chat opens once the first scan has finished\.\s*<a href="\/chat">/,
    );
    // Inverted: a run that stopped is no start: each page says no full scan has finished, and the chat offers no box it
    // cannot answer from.
    c.harness.deps.kube = kubeStub(() => c.harness.clock.now);
    for (const path of ["/cases", "/chat", "/posture", "/agents"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).toContain(noRecordOn(path));
      expect(page, path).not.toContain("Warden's first full scan has been running");
    }
    expect((await get(c, "alice", "/chat")).body).toContain('class="chat-form"');
  });

  it("shows a caution only once the first Defend self-check is overdue", async () => {
    let t = NOW.getTime() + 60_000;
    const c = await starting(() => t);
    // Defend came on with the first signature, a minute before the scan started: its first report is due two hours on.
    const due = new Date(t - 390_000 - 60_000 + 2 * 3_600_000);
    const page = (await get(c, "alice", "/defend")).body;
    const tile = screenText(/<p class="sub tile[\s\S]*?<\/p>/.exec(page)?.[0] ?? "");
    expect(tile).toContain(
      `On. Defend is being set up; its first self-check is due by ${due.toISOString().slice(11, 16)} UTC.`,
    );
    expect(tile).not.toContain("has not reported");
    expect(page).toContain('class="sub tile " data-tile-state="starting"');
    // Inverted: a verifier that wrote its heartbeat once and went quiet is silent, whatever the time.
    const beat = `${statePrefix(c.harness.state.scope)}/${HEARTBEAT_REL}`;
    await c.harness.state.putBytesConditional(beat, heartbeatBytes("1.0.0"), "application/json", { ifNoneMatch: true });
    c.harness.bucket.lastModified.set(beat, t - 2 * 3_600_000);
    expect(screenText((await get(c, "alice", "/defend")).body)).toContain(
      "On. Defend's self-check has not reported this hour.",
    );
    c.harness.bucket.lastModified.delete(beat);
    c.harness.bucket.objects.delete(beat);
    // Inverted: at the due time with no report, today's words and the mark.
    t = due.getTime();
    const late = (await get(c, "alice", "/defend")).body;
    expect(screenText(late)).toContain("On. Defend's self-check has not reported this hour.");
    expect(late).toContain('class="sub tile tile-look" data-tile-state="silent"');
  });

  it("before the first full scan starts, says on the same pages that it has not started, with Now's header", async () => {
    const c = await freshConsole({ defend: true });
    const said =
      "Warden's first full scan has not started yet. Nothing has been decided; this page fills in once it has run.";
    const nowHead = head((await get(c, "alice", "/")).body);
    for (const path of ["/posture", "/agents"]) {
      const top = head((await get(c, "alice", path)).body);
      expect(top, path).toBe(nowHead);
      expect(top, path).not.toContain(RECORD_WORDS.no_scan_word);
    }
    for (const path of ["/cases", "/chat", "/posture", "/agents"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).toContain(said);
      expect(page, path).not.toContain(noRecordOn(path));
      expect(page, path).not.toContain(NOT_QUIET);
    }
    const chat = (await get(c, "alice", "/chat")).body;
    expect(chat).toContain('class="chat-form"');
    expect(screenText(chat)).not.toContain("Ask what to fix first");
    expect((await get(c, "alice", "/")).body).not.toMatch(
      /Chat opens once the first scan has finished\.\s*<a href="\/chat">/,
    );
    // Inverted: a scan that started a day ago and wrote nothing stopped: today's words, header, box and link.
    const at = c.harness.clock.now.getTime() - DAY_MS;
    await c.harness.state.putRunStart({
      v: 1,
      run_id: demoUlid(at, "stopped scan") as never,
      instance_id: c.harness.deps.config.config.instance_id,
      started: new Date(at).toISOString(),
      trigger: "scheduled",
    });
    for (const path of ["/posture", "/agents"])
      expect(head((await get(c, "alice", path)).body)).toContain(RECORD_WORDS.no_scan_word);
    for (const path of ["/cases", "/chat", "/posture", "/agents"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).toContain(noRecordOn(path));
      expect(page, path).not.toContain("first full scan has not started");
    }
    expect((await get(c, "alice", "/chat")).body).toContain('class="chat-form"');
    // The chat says what it answers and that the record it reads is missing, never a lede that invites a question.
    expect(screenText((await get(c, "alice", "/chat")).body)).toContain(CODE_CHAT_DESCRIPTION);
    expect(screenText((await get(c, "alice", "/chat")).body)).not.toContain("Ask what to fix first");
  });

  it("puts no invitation to ask above the starting sentence on Chat", async () => {
    const page = screenText((await get(await starting(), "alice", "/chat")).body);
    expect(page).not.toContain("Ask what to fix first");
  });
});

// The same install a little later: its first full scan has ended with every record the production stages write, and the
// console's health read was made while it ran. Defend is on, its stack standing, with no heartbeat.
describe("the first-ended scenario", { timeout: 120_000 }, () => {
  const ended = (extra: Record<string, string> = {}, wall?: () => number) =>
    localConsole({ WARDEN_LOCAL_SCENARIO: "first-ended", ...extra }, wall === undefined ? {} : { wall });
  // Install's tile by its name, as "<name> <state>".
  const tile = (html: string, name: string) =>
    screenText(
      new RegExp(`<a class="tile[^"]*"[^>]*><span class="tile-name">${name}</span>[\\s\\S]*?</a>`).exec(html)?.[0] ??
        "",
    );
  const pill = (html: string) =>
    screenText(/<a class="pill health[^"]*"[^>]*data-rail-status[^>]*>[\s\S]*?<\/a>/.exec(html)?.[0] ?? "");

  it("tells the scan that ended with its verdict on the rail, Now and Install, never as one Warden cannot judge", async () => {
    const c = await ended();
    const nowHtml = (await get(c, "alice", "/")).body;
    expect(screenText(nowHtml)).toMatch(/Your (first|last) scan found/);
    expect(pill(nowHtml)).not.toContain("Cannot tell");
    const html = (await get(c, "alice", "/install")).body;
    const install = screenText(html);
    expect(install).not.toContain("Warden cannot tell yet whether it is watching");
    expect(install).not.toContain("No full scan has finished");
    expect(tile(html, "License")).toContain("OK");
    expect(tile(html, "Full run")).not.toContain("no data");
    expect(pill(html)).not.toContain("Cannot tell");
  });

  it("names the missing verdict of a scan that finished", async () => {
    const c = await ended();
    const head = await c.harness.state.getLedgerHead();
    if (head === null) throw new Error("The fixture did not record a finished scan");
    expect(c.harness.bucket.objects.delete(stateKeys.telemetry(c.harness.state.scope, head.run_id))).toBe(true);
    const html = (await get(c, "alice", "/install")).body;
    const install = screenText(html);
    expect(install).toContain(`Health verdict unavailable. The scan telemetry for run ${head.run_id}`);
    expect(install).toContain("is missing when the console checked at");
    expect(install).toContain("wardensec-verdict-read-failed");
    expect(pill(html)).toContain("Needs attention");
  });

  it("tells one Defend state on Now, Install and Defend once its verifier has reported", async () => {
    const c = await ended({ WARDEN_LOCAL_DEFEND_REPORTED: "1", WARDEN_LOCAL_ENDED_SEC: "600" });
    expect(screenText((await get(c, "alice", "/defend")).body)).toContain("On. Defend's self-check reported this hour");
    expect(screenText((await get(c, "alice", "/")).body)).not.toContain("Defend is still being set up");
    const html = (await get(c, "alice", "/install")).body;
    expect(screenText(html)).not.toContain("Defend is still being set up");
    expect(tile(html, "Defend")).not.toContain("Not due yet");
  });

  it("reads Defend's dead-man alarm read before Defend's first report as settling, never as failing", async () => {
    const c = await ended({
      WARDEN_LOCAL_DEFEND_REPORTED: "1",
      WARDEN_LOCAL_DEFEND_ALARM: "1",
      WARDEN_LOCAL_ENDED_SEC: "600",
    });
    const html = (await get(c, "alice", "/install")).body;
    expect(pill(html)).not.toContain("Failing");
    expect(tile(html, "Delivery")).not.toContain("Failing");
    expect(screenText(html)).toContain("from before Defend's first self-check reported at");
    expect(screenText((await get(c, "alice", "/defend")).body)).toContain("On. Defend's self-check reported this hour");
    // Inverted: with no report, the same reading is Defend's set-up.
    const set = await ended({ WARDEN_LOCAL_DEFEND_ALARM: "1", WARDEN_LOCAL_ENDED_SEC: "600" });
    const setHtml = (await get(set, "alice", "/install")).body;
    expect(pill(setHtml)).not.toContain("Failing");
    expect(screenText(setHtml)).toContain("Defend is still being set up: when Warden read it at");
  });

  it("tells a Defend read before its first healthy sweep as not due yet, on Install and the rail, never paused", async () => {
    const c = await ended({ WARDEN_LOCAL_DEFEND_YOUNG: "1", WARDEN_LOCAL_ENDED_SEC: "300" });
    for (const path of ["/install", "/", "/findings"]) {
      const page = screenText((await get(c, "alice", path)).body);
      expect(page, path).not.toContain("Defend is paused");
      expect(page, path).not.toContain("still being deployed");
      expect(page, path).not.toContain("still being created");
    }
    const html = (await get(c, "alice", "/install")).body;
    expect(screenText(html)).toContain(
      "Defend's verifier has reported; Warden's newest read found no healthy sweep yet. Each change check reads it again;",
    );
    expect(tile(html, "Defend")).toContain("Not due yet");
    expect(screenText(html)).not.toMatch(/First: Defend/);
    expect(screenText(html)).toContain("Who can change Defend's code: no recorded baseline");
    expect(screenText(html)).toContain("No recorded baseline for Who can change Defend's code.");
    expect(screenText(html)).not.toContain("Who can change Defend's code: not read");
    expect(screenText(html)).not.toContain("still set up as signed");
  });

  it("tells setup on Defend and System and the silence once a report is due", async () => {
    let t = NOW.getTime();
    const c = await ended({ WARDEN_LOCAL_ENDED_SEC: "600" }, () => t);
    expect(screenText((await get(c, "alice", "/defend")).body)).toMatch(
      /On\. Defend is being set up; its first self-check is due by (\d\d:\d\d) UTC\./,
    );
    expect(screenText((await get(c, "alice", "/")).body)).toContain("Needs you");
    expect(tile((await get(c, "alice", "/install")).body, "Defend")).toContain("Not due yet");
    // Two hours on with no report: the Defend page says it has not reported, and no page says it is being set up.
    t += 2 * 3_600_000 + 60_000;
    expect(screenText((await get(c, "alice", "/defend")).body)).toContain(
      "On. Defend's self-check has not reported this hour.",
    );
    expect(screenText((await get(c, "alice", "/")).body)).not.toContain("Defend is still being set up");
    expect(screenText((await get(c, "alice", "/install")).body)).not.toContain("Defend is still being set up");
  });
});

describe("the Agents page while the first full scan runs", { timeout: 60_000 }, () => {
  it("says of the agents what Settings says: allowed, and not yet known whether a model is granted", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "starting", WARDEN_LOCAL_STARTED_MIN: "6.5" });
    const agents = screenText((await get(c, "alice", "/agents")).body);
    const settings = screenText((await get(c, "alice", "/settings")).body);
    const said = `${AGENTS_STATUS_WORDS.not_run_yet.head} ${AGENTS_STATUS_WORDS.not_run_yet.line}`;
    expect(settings).toContain(said);
    expect(agents).toContain(AGENTS_STATUS_WORDS.not_run_yet.head);
    expect(agents).toContain(AGENTS_STATUS_WORDS.not_run_yet.line);
    expect(agents).not.toContain(AGENTS_STATUS_WORDS.on.head);
  });
});

describe("the attack story whose case was suspected first", { timeout: 180_000 }, () => {
  it("dates the attack and names its finding on Now, Cases, Findings and the case, never a link inside a link", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: ATTACK_SUSPECTED });
    const nested = /<a\b[^>]*>(?:(?!<\/a>)[\s\S])*?<a\b/u;
    const id = /data-k="([0-9a-f]{64})"/u.exec((await get(c, "alice", "/cases")).body)?.[1] ?? "";
    for (const path of ["/", "/cases", "/findings", `/c/${id}`]) {
      const body = (await get(c, "alice", path)).body;
      expect(body, path).not.toMatch(nested);
      expect(screenText(body), path).toContain(
        "As severe as its most severe finding: CloudTrail logging stopped or trail deleted",
      );
    }
    const now = screenText((await get(c, "alice", "/")).body);
    expect(now).toMatch(
      /Attack in progress since \d\d:\d\d UTC, for [^(]+\(the case was opened \d\d:\d\d UTC as suspected\)/,
    );
  });
});

describe("console UI polish: local fixtures", () => {
  it("M1 (stale Home): a four-day-old record with stored state watching reads Not watching, Action needed and Health Cannot tell on the served Home", async () => {
    const clock = { t: 0 };
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" }, { wall: () => NOW.getTime() + clock.t * 1000 });
    if (c.scenario === undefined) throw new Error("no scenario");
    const snap = await c.scenario.snapshot();
    const aged = {
      ...snap,
      at: new Date(Date.parse(snap.at) - 4 * DAY_MS).toISOString(),
      now: {
        ...snap.now,
        state: "watching" as const,
        last_full_read_at: new Date(Date.parse(snap.now.last_full_read_at ?? snap.at) - 4 * DAY_MS).toISOString(),
      },
    };
    const live = c.harness.deps.live;
    c.harness.deps.live = { ...live, snapshot: async () => aged } as never;
    const home = await get(c, "alice", "/");
    expect(home.body).toContain("Not watching");
    expect(home.body).toContain("Action needed");
    expect(home.body).not.toContain(">Working<");
    expect(home.body).toContain("Health Cannot tell");
    expect(home.body).not.toContain("Health OK");
    c.harness.deps.live = live;
  });

  it("M6: local signer pages opt into view transitions like the console", () => {
    expect(warrantPage("alice")).toContain("@view-transition{navigation:auto}");
    expect(demoSignerPage()).toContain("@view-transition{navigation:auto}");
  });

  it("M5: fresh test-run page carries the honest local limitation and no broken signer link", async () => {
    const c = await freshConsole({ defend: true });
    const page = await get(c, "alice", "/defend/test-run");
    expect(page.status).toBe(200);
    expect(page.body).toContain("Open your installed console to test your passkey.");
    expect(page.body).not.toContain("Sign test run");
    expect(page.body).not.toContain("/__local/sign#");
  });

  it("H1 local: the current-plan pointer is published for the scenario case", async () => {
    const clock = { t: 0 };
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" }, { wall: () => NOW.getTime() + clock.t * 1000 });
    clock.t = PLAN_READY_S + 5;
    await get(c, "alice", "/");
    if (c.scenario === undefined) throw new Error("no scenario");
    const snap = await c.scenario.snapshot();
    const kase = snap.cases.find((x) => x.response.contain_plan_id !== null);
    expect(kase).toBeDefined();
    if (kase === undefined) return;
    const bytes = await c.harness.state.getBytes(
      `${statePrefix(c.harness.state.scope)}/defend/plans/current/${kase.case_id}.json`,
    );
    expect(bytes).not.toBeNull();
    const parsed = JSON.parse(Buffer.from(bytes ?? []).toString("utf8")) as {
      v: number;
      case_id: string;
      plan_id: string;
    };
    expect(parsed).toEqual({
      v: 1,
      case_id: kase.case_id,
      plan_id: kase.response.secure_plan_id ?? kase.response.contain_plan_id,
    });
  });
});
