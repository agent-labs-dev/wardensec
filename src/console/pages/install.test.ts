import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { CheckAnswer, CheckId } from "../../checks/catalogue.js";
import type { AdoptionJournal } from "../../gate/journal.js";
import type { SelfVuln } from "../../vulns/self.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { verifyConsoleDelivery } from "../deployment-evidence.js";
import { dumpViolations } from "../words/plain.js";
import { K1, Ledger, newKey, run } from "./__fixtures__/authority.js";
import {
  absentAlarmRows,
  adoptionHtml,
  checksHtml,
  deployWindowHtml,
  footprintCard,
  INSTALL_CHECK_ACTION,
  installCheckForm,
  selfVulnsHtml,
  stackWhat,
  whereHtml,
} from "./install.js";

// /install replaces /setup and absorbs Health, Release, Footprint and Uninstall, which redirect to its sections. Health
// by piece, Version with Adopt and the gate's automatic rollback, the AWS checks with read-only Check buttons on the
// checks function, each person's door, placement and console, the console's own facts, Footprint and Uninstall. The
// Cloudflare Access branch, the hub-update and the RBAC paragraphs are gone.

// added Where it lives after Placement and console, and Parameters, the install.params list, after Placement.
// H3: an evaluator opens this page to learn where it lives and what it costs, so those come first, after the verdict.
const SECTIONS = ["health", "footprint", "where", "version", "checks", "door", "placement", "parameters", "uninstall"];
const sectionsOf = (body: string) =>
  [
    ...body.matchAll(/<section class="(?:install-section|card uninstall)" id="([a-z]+)"(?: aria-label="Health")?>/g),
  ].map((m) => m[1]);
const main = (body: string) => body.slice(body.indexOf("<main"));

const ROLLED_BACK: AdoptionJournal = {
  record_sha256: "e".repeat(64),
  release_sha256: "a".repeat(64),
  previous_sha256: null,
  rolled_back_from: "b".repeat(64),
  kube_plan_sha256: "c".repeat(64),
  phase: "rolled_back",
  since_ms: Date.parse("2026-10-20T08:00:00Z"),
  code: "GATE_ADOPT_ROLLED_BACK",
};

describe("GET /install", () => {
  it("shows the dated bootstrap closure refusal and its recovery in one sentence", async () => {
    const h = await consoleHarness();
    h.deps.bootstrapCloseRefusal = async () => ({
      ok: false,
      code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
      since: Date.parse("2026-11-27T14:44:00Z"),
      unchanged: true,
    });
    const { body } = await h.get(VIEWER, "/install");
    expect(body).toContain(
      "Bootstrap closure is still refused, unchanged since 2026-11-27T14:44:00.000Z, cause APPLIER_BOOTSTRAP_CLOSE_HOSTING, and the AWS administrator must restore the deploy role hosting to match the base stack.",
    );
  });

  it("draws the nine sections in order for an approver and a viewer, under the rail's Install, with no raw dump", async () => {
    const h = await consoleHarness();
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/install");
      expect(res.status, who).toBe(200);
      expect(res.body).toContain("<title>Install · Warden AI</title>");
      expect(res.body).toContain('<a href="/install" aria-current="page">Install</a>');
      expect(sectionsOf(res.body), who).toEqual(SECTIONS);
      // The one-line verdict opens the page, above Where it lives, with no second h1.
      const top = main(res.body);
      expect(top.indexOf('id="status"'), who).toBeGreaterThan(-1);
      expect(top.indexOf('id="status"'), who).toBeLessThan(top.indexOf('id="where"'));
      expect(top.match(/<h1[ >]/g), who).toHaveLength(1);
      // No release number in the words (W11, L6).
      expect(top, who).not.toMatch(/\(v1\.1\)|in v1\.1/);
      expect(top, who).not.toMatch(/Part of a Defend deployment[^<]*Part of a Defend deployment/);
      expect(dumpViolations(res.body), who).toEqual([]);
      // The console's own facts (S1-S7) live under Placement and console.
      expect(res.body).toContain('data-row="S1"');
    }
  });

  it.each(["absent", "denied"])("distinguishes inventory before any scan from a failed request (%s)", async (mode) => {
    const h = await consoleHarness([], { empty: true, edge: true });
    h.deps.footprint = () => (mode === "denied" ? Promise.reject(new Error("denied")) : Promise.resolve(null));
    for (const path of ["/install", "/install/pieces"]) {
      const { body } = await h.get(VIEWER, path);
      expect(body.includes("The inventory read failed."), path).toBe(mode === "denied");
      expect(body.includes("Waiting for the first inventory"), path).toBe(mode === "absent");
    }
  });

  it("gives the next inventory attempt and leaves unobserved counts out", () => {
    const at = Date.parse("2026-11-27T15:00:00Z");
    expect(footprintCard({ kind: "none" }, null, false, at)).toContain("Next full scan starts 27 Nov 2026, 15:00 UTC");
    const where = whereHtml(null);
    expect(where).toContain("Waiting for the first inventory");
    expect(where).not.toContain("The inventory read failed");
    expect(where).not.toMatch(/\d+ pieces? listed/);
  });

  it("shows dated stack status before the first scan", async () => {
    const h = await consoleHarness([], { empty: true, edge: true });
    h.deps.installStackObservation = async () => ({
      at_ms: Date.parse("2026-11-27T14:44:00Z"),
      states: { hub: "CREATE_COMPLETE", edge: "UPDATE_ROLLBACK_COMPLETE", address: "unread" },
      resource_counts: { hub: 22 },
    });
    const page = (await h.get(VIEWER, "/install")).body;
    expect(page).toContain("<code>wardensec-hub</code> OK, 22 stack resources observed");
    expect(page).toContain("<code>wardensec-edge</code> Look");
    expect(page).toContain("CloudFormation could not read wardensec-address");
    const home = (await h.get(VIEWER, "/")).body;
    expect(home).toContain("CloudFormation reported a stack problem");
    expect(home).toContain("wardensec-edge");
  });

  it("carries none of the deleted paragraphs: the Cloudflare Access branch, the hub update, the RBAC paragraph", async () => {
    const h = await consoleHarness();
    const body = main((await h.get(ALICE, "/install")).body);
    for (const gone of [
      /Cloudflare/i,
      /(?<!<code>|data-identity=")wardensec-iac-deploy/,
      /Update wardensec-hub/i,
      /\bRBAC\b/,
      /INSTALL\.md/,
    ]) {
      expect(body).not.toMatch(gone);
    }
  });

  it("answers the old addresses with a redirect to the section that took their place, the window kept", async () => {
    const h = await consoleHarness();
    const cases: [string, string][] = [
      ["/setup", "/install#placement"],
      ["/health", "/install#health"],
      ["/health?window=7d", "/install?window=7d#health"],
      ["/release", "/install#version"],
      ["/footprint", "/install#footprint"],
      ["/uninstall", "/install#uninstall"],
    ];
    for (const [from, to] of cases) {
      const res = await h.get(VIEWER, from);
      expect([res.status, res.headers.location], from).toEqual([301, to]);
    }
    // The rail's health pill opens Install's Health.
    expect((await h.get(VIEWER, "/install")).body).toMatch(/class="pill health[^"]*" href="\/install#health"/);
  });
});

describe("Install › AWS checks", () => {
  const answer = (check: CheckId): CheckAnswer => ({
    check,
    status: "needed",
    source: "aws",
    at: "2026-10-22T09:00:00Z",
    items: [{ subject: "wardensec.example.com", status: "needed", reason: "ns_mismatch" }],
  });

  it.each([false, true])("labels only a recorded one-token probe, preview=%s", (preview) => {
    const check = "bedrock_access";
    const html = checksHtml({
      preview,
      intents: null,
      checkable: false,
      asked: { check, answer: { ...answer(check), items: [{ subject: "lead", status: "done", reason: "model_ok" }] } },
    });
    const row = html.match(/<li><code>lead<\/code>[^<]+<\/li>/)?.[0] ?? "";
    expect(row).toContain("one-token probe");
    expect(row.includes("preview, not in this release")).toBe(preview);
  });

  it.each(["dns_delegation", "email_confirmed", "eks_access_entries", "org_trusted_access"] as const)(
    "keeps preview labels off a recorded %s answer",
    (check) => {
      const html = checksHtml({
        preview: true,
        checkable: false,
        intents: null,
        asked: { check, answer: { ...answer(check), at: null } },
      });
      const row = html.split(`<tr data-check="${check}">`)[1]?.split("</tr>")[0];
      expect(row).toContain("<code>wardensec.example.com</code>");
      expect(row).not.toContain("not in this release");
    },
  );

  it("gives an approver one read-only Check per guided step, and a viewer none", async () => {
    const h = await consoleHarness();
    h.deps.checks = () => Promise.resolve(null);
    const keeper = (await h.get(ALICE, "/install")).body;
    for (const id of ["bedrock_access", "dns_delegation", "eks_access_entries", "org_trusted_access"]) {
      expect(keeper).toContain(`action="${INSTALL_CHECK_ACTION}/${id}"`);
    }
    expect(keeper).toContain("Check recipients in Settings");
    expect(keeper).not.toContain(`action="${INSTALL_CHECK_ACTION}/email_confirmed"`);
    expect(keeper.match(/data-delivery=/g)).toHaveLength(1);
    expect((await h.get(VIEWER, "/install")).body).not.toContain(`action="${INSTALL_CHECK_ACTION}/`);
  });

  it("asks the checks function for that check alone, and draws its answer in the catalog's words", async () => {
    const h = await consoleHarness();
    const asked: string[] = [];
    h.deps.checks = (c) => {
      asked.push(c);
      return Promise.resolve(answer(c));
    };
    const res = await h.post(ALICE, `${INSTALL_CHECK_ACTION}/dns_delegation`, {}, installCheckForm("dns_delegation"));
    expect(res.status).toBe(200);
    expect(asked).toEqual(["dns_delegation"]);
    const row = res.body.slice(res.body.indexOf('data-check="dns_delegation"'));
    expect(row).toContain("Needs you");
    expect(row).toContain("<code>wardensec.example.com</code>");
    expect(dumpViolations(res.body)).toEqual([]);
  });

  it("shows two confirmed topic reads without marking delivery done after Check", async () => {
    const h = await consoleHarness();
    h.deps.checks = (check) =>
      Promise.resolve({
        ...answer(check),
        status: "needed",
        items: [
          { subject: "wardensec-pager", status: "needed", reason: "sub_authenticated", detail: "1" },
          { subject: "wardensec-notice", status: "done", reason: "sub_confirmed", detail: "1" },
        ],
      });
    const res = await h.post(ALICE, `${INSTALL_CHECK_ACTION}/email_confirmed`, {}, installCheckForm("email_confirmed"));
    const row = res.body.match(/<tr data-check="email_confirmed">[\s\S]*?<\/tr>/)?.[0];
    expect(row).toContain("Check recipients in Settings");
    expect(row).not.toContain("Pager topic: 1 confirmed email subscription");
    expect(res.body.match(/Pager topic: 1 confirmed email subscription/g)).toHaveLength(1);
    expect(res.body).toContain("confirmed with an authenticated request");
    expect(res.body).toContain("Notice topic: 1 confirmed email subscription");
    expect(row).not.toContain('class="pill ok"');
  });

  it("shows a fresh empty Pager on the Delivery tile before any scan, then explains a limited Check", async () => {
    const h = await consoleHarness([], { empty: true });
    h.deps.checks = (check) =>
      Promise.resolve({
        ...answer(check),
        at: h.clock.now.toISOString(),
        items: [
          { subject: "wardensec-pager", status: "needed", reason: "no_email_subscription" },
          { subject: "wardensec-notice", status: "done", reason: "sub_confirmed", detail: "1" },
        ],
      });
    const path = `${INSTALL_CHECK_ACTION}/email_confirmed`;
    const form = installCheckForm("email_confirmed");
    const checked = await h.post(ALICE, path, {}, form);
    const tile = checked.body.match(/<span class="tile-name">Delivery<\/span>[\s\S]*?<\/a>/)?.[0];
    expect(tile).not.toContain("No Pager email subscription");
    expect(checked.body.match(/No Pager email subscription/g)).toHaveLength(1);
    expect(tile).not.toContain("Not due yet");
    h.deps.checks = (check) => Promise.resolve({ check, status: "limited", source: null, at: null, items: [] });
    const limited = await h.post(ALICE, path, {}, form);
    expect(limited.body).toContain("Asked too often");
    expect(limited.body).not.toContain("This check&#39;s reading");
  });

  it("refuses a check outside the list and a viewer, and says when it cannot ask or got no answer", async () => {
    const h = await consoleHarness();
    const asked: string[] = [];
    h.deps.checks = (c) => {
      asked.push(c);
      return Promise.resolve(null);
    };
    await h.post(ALICE, `${INSTALL_CHECK_ACTION}/secrets_dump`, {}, installCheckForm("unknown"));
    expect(
      (await h.post(VIEWER, `${INSTALL_CHECK_ACTION}/dns_delegation`, {}, installCheckForm("dns_delegation"))).status,
    ).toBe(403);
    expect(asked).toEqual([]);
    const none = await h.post(
      ALICE,
      `${INSTALL_CHECK_ACTION}/email_confirmed`,
      {},
      installCheckForm("email_confirmed"),
    );
    expect(asked).toEqual(["email_confirmed"]);
    expect(none.body).toContain("The checks function returned an unreadable result.");
    h.deps.checks = (check) => Promise.resolve(answer(check));
    const retried = await h.post(
      ALICE,
      `${INSTALL_CHECK_ACTION}/dns_delegation`,
      {},
      installCheckForm("dns_delegation"),
    );
    expect(retried.status).toBe(200);
    expect(retried.body).not.toContain("unreadable result");
    h.deps.checks = undefined;
    expect((await h.get(ALICE, "/install")).body).toContain("This console cannot ask the checks function.");
  });
});

describe("Install › Version and Door, from the install service's journal", () => {
  it("separates delivery verification and local trust commands from the release status", async () => {
    const h = await consoleHarness();
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)]);
    h.deps.authority = {
      fold: async () => run(ledger),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    h.deps.gateAdoption = async () => ({
      at_ms: ROLLED_BACK.since_ms,
      adoption: { ...ROLLED_BACK, code: "GATE_ATTEMPT_UNKNOWN" },
    });
    const html = (await h.get(VIEWER, "/install/reference/version")).body;
    expect(html).toContain("Could not verify delivery now.");
    expect(html).toContain('<pre class="panel-head"><code class="mono">warden --root-sha256=');
    expect(html).toContain('<pre class="panel-head"><code class="mono">warden version --trust</code>');
    expect(html.replace(/<[^>]+>/g, "")).not.toMatch(/Run Runs|\dwarden |Copy (?:prints|to verify|again)/);
    expect(html).toContain("Install ");
    expect(html).toContain(`Account ${ledger.account}`);
  });

  it("shows the recorded delivery warning before separate trust and verification commands", async () => {
    const view = await verifyConsoleDelivery(
      {
        at_ms: ROLLED_BACK.since_ms,
        adoption: { ...ROLLED_BACK, phase: "delivered", code: null },
      },
      null,
    );
    const html = adoptionHtml(view, null);
    expect(html).toContain("Delivery was recorded by the Gate. It is not verified here.");
    expect(html).toContain("Verify the current deployment.");
    expect(html.match(/<pre class="panel-head">/g)).toHaveLength(2);
    expect(html.replace(/<[^>]+>/g, "")).not.toMatch(/Run Runs|Copy (?:to verify|prints)/);
  });

  it("offers the installation administrator for unclear organization release delivery", () => {
    const ledger = new Ledger();
    const orgId = "o-abcdefghij";
    ledger.genesis([newKey(K1)], undefined, {}, [
      { stack: "hub", name: "OrgId", shown: orgId, value_sha256: createHash("sha256").update(orgId).digest("hex") },
    ]);
    const view = { at_ms: ROLLED_BACK.since_ms, adoption: { ...ROLLED_BACK, code: "GATE_ATTEMPT_UNKNOWN" as const } };
    const html = adoptionHtml(view, run(ledger));
    expect(html).toContain("Ask the installation administrator to review the running workloads and stack events.");
    expect(html).not.toContain("upgrade --to");
  });

  it("shows an automatic rollback when one happened, and the recovery commands behind one Details", async () => {
    const h = await consoleHarness();
    h.deps.gateAdoption = () => Promise.resolve({ at_ms: ROLLED_BACK.since_ms, adoption: ROLLED_BACK });
    const body = (await h.get(VIEWER, "/install")).body;
    const version = body.slice(body.indexOf('id="version"'), body.indexOf('id="checks"'));
    expect(version).toContain('data-adoption="rolled_back"');
    expect(version).toContain("release aaaaaaaaaaaa and confirmed it running");
    expect(version).toContain("returned from release bbbbbbbbbbbb");
    expect(version).toMatch(
      /<details class="fold" data-recovery>[\s\S]*warden refresh[\s\S]*door reissue[\s\S]*sign-offline/,
    );
    expect(dumpViolations(body)).toEqual([]);
  });

  it("says plainly when the install service has reported no adoption, and names versions from the ledger when it knows them", () => {
    expect(adoptionHtml(null, null)).toContain("Could not read a release delivery or running-workload check");
    expect(
      adoptionHtml({ at_ms: 0, adoption: { ...ROLLED_BACK, phase: "watching", rolled_back_from: null } }, null),
    ).toContain("checking the image digests of pods owned by Warden");
  });

  it("asks for a new adoption only when a held release has a refusal receipt", () => {
    const held = {
      at_ms: ROLLED_BACK.since_ms,
      adoption: { ...ROLLED_BACK, phase: "held" as const, code: "GATE_KUBE_DRIFT" as const },
    };
    expect(adoptionHtml(held, null)).toContain("The rollout is on hold.");
    expect(adoptionHtml({ ...held, refusal: "GATE_KUBE_REFUSED" }, null)).toContain(
      "Sign a new adoption to try again.",
    );
  });

  it.each(["eks", "ecs"] as const)("shows delivered and measured running separately on %s", async (hosting) => {
    const h = await consoleHarness();
    if (hosting === "ecs") Object.assign(h.deps.config, { hosting });
    const at = ROLLED_BACK.since_ms;
    const adoption = { ...ROLLED_BACK, record_sha256: null, rolled_back_from: null, kube_plan_sha256: null };
    h.deps.gateAdoption = async () => ({
      at_ms: at,
      adoption: {
        ...adoption,
        phase: "delivered",
        code: "GATE_ADOPT_HEALTH_UNPROVEN",
      },
    });
    const first = (await h.get(VIEWER, "/install")).body;
    expect(first).toContain('data-adoption="delivered"');
    expect(first).toContain("was delivered. The install service could not yet confirm it is running");
    expect(first).not.toContain("and settled");

    h.deps.gateAdoption = async () => ({ at_ms: at, adoption: { ...adoption, phase: "settled", code: null } });
    const next = (await h.get(VIEWER, "/install")).body;
    expect(next).toContain('data-adoption="settled"');
    expect(next).toContain("confirmed release aaaaaaaaaaaa running by checking");
    expect(next).toContain(
      hosting === "ecs"
        ? "ECS service counts, task definitions and running container image digests"
        : "the image digests of pods owned by Warden and the scan schedules",
    );
  });

  it("shows the current session before the installer reports other sign-ins", async () => {
    const h = await consoleHarness();
    const before = (await h.get(VIEWER, "/install")).body;
    expect(before).toContain("Console session verified at");
    expect(before).toContain("Other sign-ins could not be read.");
    expect(before).not.toContain("The installer has not reported anyone");
    h.deps.gateDoors = () =>
      Promise.resolve({
        at_ms: 1,
        rows: [
          { username: "wd-owner", record_sha256: null, state: "open" },
          { username: "wd-k_<b>x</b>", record_sha256: null, state: "mismatch" },
        ],
      });
    const body = (await h.get(VIEWER, "/install")).body;
    const door = body.slice(body.indexOf('id="door"'), body.indexOf('id="placement"'));
    expect(door).toContain("At first sign-in, set a new password and an authenticator app.");
    expect(door).toContain("The setup sign-in (the owner address typed at setup)");
    expect(door).toContain("Account confirmed.");
    expect(door).toContain("Sign-in service checked by the installer at");
    expect(door).toContain("wd-k_&lt;b&gt;x&lt;/b&gt;");
    expect(door).not.toContain("<b>x</b>");
    expect(door).toContain("No sign-in was made because the stored address did not match the signature.");
    expect(door).toContain("Sign a new invitation under Settings, People.");
  });
});

// Install › Version › Known vulnerabilities in this Warden release.
describe("Install › Version › Known vulnerabilities in this Warden release", () => {
  const vuln = (over: Partial<SelfVuln> = {}): SelfVuln => ({
    advisory: "CVE-2026-0001",
    component: "org.apache.logging.log4j/log4j-core",
    installed: "2.14.1",
    fixed: "2.15.0",
    band: "fix_now",
    severity: "high",
    workloads: ["wardensec", "wardensec-console"],
    fixed_in_release: "1.1.0",
    ...over,
  });
  const versionOf = (body: string) => body.slice(body.indexOf('id="version"'), body.indexOf('id="checks"'));

  it("says it was not checked when nothing was read, never that nothing was found", async () => {
    const h = await consoleHarness();
    const body = versionOf((await h.get(VIEWER, "/install")).body);
    expect(body).toContain("Known vulnerabilities in this Warden release");
    expect(body).toContain("No advisory check result available for this release.");
    expect(body).not.toContain("No advisory matches");
    h.deps.selfVulns = () => Promise.reject(new Error("down"));
    expect(versionOf((await h.get(VIEWER, "/install")).body)).toContain(
      "No advisory check result available for this release.",
    );
  });

  it("says none match, and how many entries of the list it could not read", () => {
    expect(selfVulnsHtml({ release: "1.0.0", vulns: [], unread_components: 0 })).toContain(
      "No advisory matches the software list of release 1.0.0.",
    );
    expect(selfVulnsHtml({ release: "1.0.0", vulns: [], unread_components: 2 })).toContain(
      "2 entries of the list could not be read",
    );
  });

  it("lists every match with its band, where it runs and the release that fixes it, for an approver and a viewer", async () => {
    const h = await consoleHarness();
    h.deps.selfVulns = () =>
      Promise.resolve({
        release: "1.0.0",
        vulns: [vuln(), vuln({ advisory: "CVE-2026-0003", band: "plan", fixed: null, fixed_in_release: null })],
        unread_components: 0,
      });
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/install");
      const body = versionOf(res.body);
      expect(body).toContain("2 advisories match the software list of release 1.0.0.");
      expect(body).toContain("<code>CVE-2026-0001</code>");
      expect(body).toContain("Fix now");
      expect(body).toContain("wardensec, wardensec-console");
      expect(body).toContain("release 1.1.0");
      expect(body).toContain("No newer verified release fixes it yet");
      expect(body).toContain("no fix known");
      expect(dumpViolations(res.body), who).toEqual([]);
    }
  });

  it("session cutoffs what the list names and escapes it", () => {
    const html = selfVulnsHtml({
      release: "1.0.0",
      vulns: [vuln({ component: "<img src=x onerror=alert(1)>", installed: '"><script>' })],
      unread_components: 0,
    });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script>");
    expect(html).toContain('class="untrusted"');
  });
});

describe("Install in plain words (H3, W35, L6)", () => {
  it("shows each role's configured Bedrock model id as data beside the Bedrock check, and a role that is off as off", () => {
    const html = checksHtml({
      intents: null,
      checkable: false,
      asked: null,
      models: [
        { role: "Lead", id: "us.anthropic.example-model-v1:0" },
        { role: "Second opinion", id: null },
      ],
    });
    const row = /<tr data-check="bedrock_access">[\s\S]*?<\/tr>/.exec(html)?.[0] ?? "";
    expect(row).toContain("Configured Bedrock models:");
    expect(row).toContain("Lead: <code>us.anthropic.example-model-v1:0</code>");
    expect(row).toContain("Second opinion: off");
    expect(html.match(/Configured Bedrock models/g)).toHaveLength(1);
  });

  it("says when a stack exists once, never twice in one row", () => {
    expect(stackWhat("Part of a Defend deployment: the guard.", "defend")).toBe(
      "Part of a Defend deployment: the guard.",
    );
    expect(stackWhat("The roles Defend uses to act.", "defend")).toBe(
      "The roles Defend uses to act. Part of a Defend deployment.",
    );
    expect(stackWhat("The hub.", "always")).toBe("The hub.");
  });
});

describe("the alarm rows setup decides", () => {
  const hub = (inAccount: string) =>
    ({
      degraded: null,
      genesis: { params: [{ stack: "hub", name: "TrailLogGroupInAccount", shown: inAccount, value_sha256: "0" }] },
    }) as never;

  it("uses the effective signed group even when setup skipped both trail alarms", () => {
    const changed = (shown: string | null, degraded: string | null = null, flag = "false") =>
      ({
        degraded,
        genesis: { params: [{ stack: "hub", name: "TrailLogGroupInAccount", shown: "false" }] },
        install_records: {
          params: [
            {
              stack: "hub",
              name: "TrailLogGroupInAccount",
              shown: flag,
              value_sha256: createHash("sha256").update(flag).digest("hex"),
              by: flag === "true" ? "a".repeat(64) : null,
            },
            {
              stack: "hub",
              name: "TrailLogGroupName",
              shown,
              by: "a".repeat(64),
              value_sha256: createHash("sha256")
                .update(shown ?? "")
                .digest("hex"),
              until_ms: null,
            },
          ],
        },
      }) as never;
    expect(absentAlarmRows(changed("/aws/cloudtrail/hub", null, "true")).size).toBe(0);
    expect([...absentAlarmRows(changed("/archive/trail")).values()]).toEqual([null, null]);
    expect([...absentAlarmRows(changed("aws/wardensec-no-trail")).values()]).toEqual([null, null]);
    for (const state of [changed(null), changed("arn:aws:logs:foreign"), changed("/trail", "unread")])
      expect([...absentAlarmRows(state).values()]).toEqual(["Not read", "Not read"]);
  });

  it("calls the trail alarms missing only once the first signature records that the hub made them", () => {
    // Before the first signature nothing says whether the hub made them: not read, never missing.
    expect([...absentAlarmRows(null).values()]).toEqual(["Not read", "Not read"]);
    expect([...absentAlarmRows({ degraded: null, genesis: null } as never).keys()]).toEqual([
      "unexpected_write",
      "error_burst",
    ]);
    // Made: no row of their own, so a whole read that lacks them says they are missing.
    expect(absentAlarmRows(hub("true")).size).toBe(0);
    // Not made: said so.
    expect([...absentAlarmRows(hub("false")).values()]).toEqual([null, null]);
  });
});

describe("Install › Sign-in session length", () => {
  it("shows the default 8-hour session length, authenticated install identity, and reflects a signed SessionHours value", async () => {
    const h = await consoleHarness();
    const defaultDoor = (await h.get(VIEWER, "/install/reference/door")).body;
    expect(defaultDoor).toContain("You stay signed in for 8 hours.");
    expect(defaultDoor).toContain("abcdefgh");
    expect(defaultDoor).toContain("••••9012");
    expect(defaultDoor).not.toContain("123456789012");
    expect(defaultDoor).toContain("eu-central-1");
    expect(defaultDoor).toContain("wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com");

    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const folded = run(L);
    const withSigned = {
      ...folded,
      install_records: {
        ...folded.install_records,
        params: [
          ...folded.install_records.params,
          {
            stack: "edge" as const,
            name: "SessionHours",
            value_sha256: "0".repeat(64),
            by: "r1",
            until_ms: null,
            shown: "12",
          },
        ],
      },
    };
    h.deps.authority = {
      fold: async () => withSigned,
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const signedDoor = (await h.get(VIEWER, "/install/reference/door")).body;
    expect(signedDoor).toContain("You stay signed in for 12 hours.");
  });

  it("shows the chosen display name for an email-keyed or UUID owner door without exposing raw email or wd-owner", async () => {
    const h = await consoleHarness();
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const folded = run(L);
    h.deps.authority = {
      fold: async () => folded,
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      genesis: {
        founderEmail: "owner@example.com",
        params: [],
      } as never,
    };
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    h.deps.gateDoors = async () => ({
      at_ms: 1,
      rows: [{ username: uuid, record_sha256: null, state: "open" }],
    });
    const door = (await h.get(VIEWER, "/install/reference/door")).body;
    expect(door).toContain('<th scope="row">AB</th>');
    expect(door).not.toContain("wd-owner");
    expect(door).not.toContain("owner@example.com");
    expect(door).not.toContain(uuid);
  });
});

describe("Install › Signed overview visibility (M5)", () => {
  it("renders advisory-feed status and next full scan time outside any collapsed fold on the signed overview", async () => {
    const h = await consoleHarness();
    h.deps.config = { ...h.deps.config, installedScanner: true, hosting: "ecs" };
    h.deps.kube = undefined;
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const folded = run(L);
    h.deps.authority = {
      fold: async () => folded,
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    h.deps.advisoryStatus = () => Promise.reject(new Error("AccessDenied"));

    const res = await h.get(VIEWER, "/install");
    expect(res.status).toBe(200);
    const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
    expect(main).toContain('class="fold install-reference-links"');

    // Strip all collapsed <details> blocks: advisory status and next full scan must be visible without a click.
    const visibleWithoutClick = main.replace(/<details\b[^>]*>[\s\S]*?<\/details>/g, "");
    expect(visibleWithoutClick).toContain('data-advisory-state="read_failed"');
    expect(visibleWithoutClick).toContain("data-next-scan");
    expect(visibleWithoutClick).toContain("Next full scan:");

    // And they are not duplicated inside the reference fold.
    const fold = main.match(/<details class="fold install-reference-links">([\s\S]*?)<\/details>/)?.[1] ?? "";
    expect(fold).not.toContain("data-advisory-state=");
    expect(fold).not.toContain("data-next-scan");
  });

  it("surfaces an expired install marker on Install when live GateBootstrap=yes disagrees with signed no", async () => {
    const { createHash } = await import("node:crypto");
    const shaNo = createHash("sha256").update("no", "utf8").digest("hex");
    const h = await consoleHarness();
    h.deps.config = { ...h.deps.config, installedScanner: true, hosting: "ecs" };
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const baseFold = run(L);
    const folded = {
      ...baseFold,
      install_records: {
        ...baseFold.install_records,
        params: [
          ...baseFold.install_records.params.filter((p) => !(p.stack === "gate" && p.name === "GateBootstrap")),
          { stack: "gate" as const, name: "GateBootstrap", shown: "no", value_sha256: shaNo, by: null, until_ms: null },
        ],
      },
    };
    h.deps.authority = {
      fold: async () => folded,
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    h.deps.hubParameterStack = async () => ({
      retryAt: h.clock.now.getTime() + 30_000,
      checks: {
        gate: { verified: true, createdMs: h.clock.now.getTime() - 73 * 3_600_000, params: { GateBootstrap: "yes" } },
      },
    });

    const installRes = await h.get(VIEWER, "/install");
    expect(installRes.status).toBe(200);
    expect(installRes.body).toContain('data-install-window="expired_marker_unclosed"');
    expect(installRes.body).toContain("Signed no · running yes (read at ");
    expect(installRes.body).toContain(`upgrade --to &quot;\${WARDEN_RELEASE:?Set WARDEN_RELEASE}&quot;`);
    expect(installRes.body).not.toContain("reverts on its own");
  });
});

it("presents every endpoint switch command with a separate copy control and warning", () => {
  const html = deployWindowHtml();
  for (const action of ["stop", "start", "remove"]) {
    expect(html).toContain(`<code class="mono">warden edge ${action}</code> <button type="button" data-copy`);
  }
  expect(html).toContain("Runs on");
  const actions = html.match(/<p>[\s\S]*?<\/p>/g) ?? [];
  for (const name of ["stop", "remove", "start"]) {
    const line = actions.find((p) => p.includes(`warden edge ${name}</code>`));
    expect(line, name).toBeDefined();
    expect(line?.includes("Danger."), name).toBe(name !== "start");
  }
});
