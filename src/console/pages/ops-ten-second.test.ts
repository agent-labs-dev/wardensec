import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { type ParamsManifest, STACK_TEMPLATES } from "../../authority/kernel/kinds/install-params.js";
import { sha256Hex } from "../../model/primitives.js";
import { releaseCommand } from "../../release/command.js";
import { ALICE, consoleHarness, NOW } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { commandSnippet, OPERATOR_SESSION } from "../terminal-command.js";
import { run as foldLedger, K1, Ledger, newKey } from "./__fixtures__/authority.js";
import { defendStateStepsCard } from "./defend.js";
import { type HealthDetail, needsPerson, timingBlock } from "./health.js";
import { whereHtml } from "./install.js";
import { paramsHtml } from "./params.js";
import { versionHtml } from "./release.js";
import { parseSettingsTab, settingsBody } from "./settings/index.js";

function signedFold(orgId?: string): FoldState {
  const L = new Ledger();
  const params =
    orgId === undefined ? [] : [{ stack: "hub", name: "OrgId", shown: orgId, value_sha256: sha256Hex(orgId) }];
  L.genesis([newKey(K1)], undefined, {}, params);
  return foldLedger(L);
}

describe("ops ten-second hierarchy across Defend, Install, Health, Version, Parameters and Settings", () => {
  it("Defend opens with explicit state word and numbered activation steps (machine, identity, time, command)", () => {
    const html = defendStateStepsCard("licensed_not_deployed", "7 Dec 2026, 12:00 UTC");
    expect(html).toContain('data-defend-canonical-state="licensed_not_deployed"');
    expect(html).toContain("Licensed (not deployed)");
    expect(html).toContain("data-defend-steps");
    expect(html).toContain("Verify license");
    expect(html).toContain("Deploy Defend stack");
    expect(html).toContain("Sign first standing order or plan");
    expect(html).toContain("the computer that ran setup");
    expect(html).toContain("AWS administrator");
    expect(html).toContain("10–15 minutes");
    expect(html).toContain('<code class="mono">warden defend on</code>');
    expect(html).not.toContain("Install shows the command");
    expect(html).not.toContain("Install health for deployment recovery");
  });

  it("Install Needs a person sorts Failing before Not checked and Look, and grades Defend with a status row", () => {
    const html = needsPerson(
      null,
      false,
      [],
      [],
      null,
      null,
      {
        kind: "requested",
        state: "not_deployed",
        at: NOW.getTime(),
        words: "Defend was requested and is not deployed.",
      },
      [
        {
          check: "coverage.reads",
          kind: "look",
          text: "Advisory check row.",
          act: { text: "Check", href: "/coverage" },
          since: null,
          due: null,
          code: null,
        },
        {
          check: "alarms.pager",
          kind: "unknown",
          text: "Unknown alarm row.",
          act: { text: "Check", href: "/settings#alerts" },
          since: null,
          due: null,
          code: null,
        },
        {
          check: "assurance.drift",
          kind: "fail",
          text: "Failing bootstrap row.",
          act: { text: "Fix", href: "/install/reference/parameters" },
          since: null,
          due: null,
          code: null,
        },
      ],
    );

    const failIdx = html.indexOf("Failing bootstrap row.");
    const unknownIdx = html.indexOf("Unknown alarm row.");
    const lookIdx = html.indexOf("Advisory check row.");
    expect(failIdx).toBeGreaterThan(0);
    expect(unknownIdx).toBeGreaterThan(failIdx);
    expect(lookIdx).toBeGreaterThan(unknownIdx);
    expect(html).toContain("Open Defend");
    expect(html).toContain("need-status");
  });

  it("Install pieces opens with capability summary table before collapsed architecture disclosure", () => {
    const html = whereHtml(null, true, null, "us-east-1", true);
    const summaryIdx = html.indexOf("data-pieces-summary");
    const archIdx = html.indexOf("data-pieces-architecture");
    expect(summaryIdx).toBeGreaterThanOrEqual(0);
    expect(archIdx).toBeGreaterThan(summaryIdx);
    expect(html).toContain("What Warden reads");
    expect(html).toContain("What Warden can change");
    expect(html).toContain("What stays read-only");
  });

  it("Health omits p50/p95 on single-run timing (from 1 run) and warns explicitly on capped counters", () => {
    const detail: HealthDetail = {
      self: null,
      runs: [
        {
          run_id: "01J9TESTRUN000000000000001",
          started: "2026-12-07T11:00:00Z",
          sealed_at: "2026-12-07T11:05:00Z",
          slo: { levels: [] },
          steps: [
            {
              step: "collect_aws",
              duration_ms: 42_000,
              wall_ms: 600_000,
              ops: [{ budget: "api_calls", used: 5000, limit: 5000 }],
            },
          ],
          memory: { heap_peak_mb: 256, heap_limit_mb: 1024, rss_peak_mb: 400, container_limit_mb: 2048 },
          collect: {
            cells_expected: 100,
            status: { OK: 98, CAPPED: 2 },
            by_collector: {},
            by_scope: [],
            families: [],
            event_source: "trail_stream",
          },
          intel: {
            model_state: "off",
            tripped_until: null,
            day_usd_micros: 0,
            day_cap_micros: 0,
            calls: [],
            graph: null,
            gates: {},
            fq_refusals: {},
            canary: { planted: {}, hits: [] },
            claims: [],
          },
          integrity: { chain: "ok", receipts: 10, ledger: "ok" },
          alarms: [],
          obs_self: { telemetry: 1, counters: 1, runs: 1 },
        } as never,
      ],
      refused: 0,
    };
    const html = timingBlock(detail);
    expect(html).toContain("from 1 run");
    expect(html).not.toContain("<td>p50 ");
    expect(html).not.toContain("<td>p95 ");
    expect(html).toContain('data-capped-counter="true"');
    expect(html).toContain("Counter capped");
  });

  it("gives the specific Version check for absent runtime or release proof", () => {
    const state = signedFold();
    const base = { state, signing: null, trust: null, now_ms: Date.parse("2026-10-20T09:00:00Z") };
    const none = versionHtml({ ...base, running: null });
    expect(none).toContain("Check the image tag on the running scanner.");
    expect(none).not.toContain(".:");
    const unsigned = versionHtml({
      ...base,
      running: { version: "0.5.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) },
    });
    expect(unsigned).toContain("are unconfirmed. Check the signing details below.");
    expect(unsigned).toContain("Cannot verify");
  });
  it("Version puts Genuine and current verdict and How to upgrade first, folding signing details", () => {
    const state = signedFold();
    const config = {
      state,
      now_ms: Date.parse("2026-10-20T09:00:00Z"),
      running: {
        version: "0.5.0",
        release_sha256: "a".repeat(64),
        kernel_sha256: "b".repeat(64),
      },
      signing: null,
      trust: {
        root_version: 1,
        thresholds: { release: 2, root: 2 },
        keys: [
          { kid: "k1", role: "release", class: "security_key", custody: "yubikey" },
          { kid: "k2", role: "release", class: "security_key", custody: "yubikey" },
        ],
        signers: [
          { kid: "k1", class: "security_key", custody: "yubikey" },
          { kid: "k2", class: "security_key", custody: "yubikey" },
        ],
        pending: [],
      } as never,
    };
    const adopted = {
      ...config.running,
      seq: 1,
      channel: "stable" as const,
      files: new Map<string, string>(),
      schema: { authority: 1, config: 1, ledger: 1, state: 1 },
    };
    const newer = { ...adopted, version: "0.6.0", seq: 2, release_sha256: "c".repeat(64) };
    const candidate = { ...newer, seq: 3, release_sha256: "d".repeat(64), channel: "candidate" as const };
    const stocked = { running: config.running, refused: [], releases: [adopted] };
    const html = versionHtml({ ...config, stocked });
    const dated = (index_expires: string) =>
      versionHtml({
        ...config,
        stocked: { ...stocked, index_expires, read_at_ms: Date.parse("2026-10-20T09:00:00Z") },
      });
    expect(html).not.toContain("data-index-end");
    expect(dated("2027-03-25T21:49:56Z")).toContain("The signed release index ends on 25 Mar 2027, 21:49 UTC.");
    expect(dated("2026-10-20T09:00:00Z")).toContain(
      '<p class="warn" data-index-end>The signed release index ended on 20 Oct 2026, 09:00 UTC, so this install cannot move to another release.',
    );
    for (const input of [
      config,
      { ...config, stocked: null },
      { ...config, stocked: { ...stocked, releases: [] } },
      { ...config, stocked: { ...stocked, releases: [newer] } },
      { ...config, stocked, state: { ...state, trust: { ...state.trust, adopted: null } } },
      { ...config, stocked, running: newer },
    ]) {
      const verdict = versionHtml(input).split("</section>")[0];
      expect(verdict).toContain('data-version-verdict="neutral"');
      expect(verdict).toContain("Cannot verify");
      expect(verdict).toContain("is genuine");
      expect(verdict).not.toContain("genuine and current");
      expect(verdict).not.toContain(">Yes<");
    }
    const firstCard = (body: string) => body.split("</section>")[0];
    expect(firstCard(versionHtml(config))).toContain("Check the bucket listing with an administrator.");
    expect(firstCard(versionHtml({ ...config, stocked: null }))).toContain("Check list access and reload Version.");
    expect(firstCard(versionHtml({ ...config, stocked, running: newer }))).toContain("Compare their fingerprints");
    const show = (releases: (typeof adopted | typeof candidate)[]) =>
      versionHtml({ ...config, stocked: { ...stocked, releases } });
    expect(show([candidate, adopted])).toContain('data-version-verdict="ok"');
    for (const releases of [
      [newer, adopted],
      [candidate, newer, adopted],
    ]) {
      const behind = show(releases);
      expect(behind).toContain('data-version-verdict="warn"');
      expect(behind).toContain("newer release");
      expect(behind).toContain(">No<");
    }
    const hour = versionHtml({
      ...config,
      stocked,
      state: { ...state, adoption_review: { keepers: 2, quorum: 2, solo: false, lock_s: 3600 } },
    });
    expect(hour).toContain("1 hour after approval");
    expect(hour).not.toContain("1 hours");

    const noRuntime = versionHtml({ ...config, running: null });
    expect(noRuntime).toContain('data-version-verdict="neutral"');
    expect(noRuntime).toContain("Cannot verify");
    expect(noRuntime).not.toContain("is genuine and current");
    const verdictIdx = html.indexOf('data-version-verdict="ok"');
    const upgradeIdx = html.indexOf("data-upgrade-block");
    const tableIdx = html.indexOf("data-release-now");
    const signingFoldIdx = html.indexOf("data-signing-details");
    expect(verdictIdx).toBeGreaterThan(0);
    expect(verdictIdx).toBeLessThan(tableIdx);
    expect(upgradeIdx).toBeGreaterThan(verdictIdx);
    expect(signingFoldIdx).toBeGreaterThan(upgradeIdx);
    expect(html).toContain("Genuine and current release?");
    expect(html).toContain("Yes");
    expect(html).toContain("2 of 2 release signatures verified");
    expect(html).toContain(commandSnippet(releaseCommand("upgrade"), OPERATOR_SESSION));
    expect(html).toContain("upgrade --to");
    expect(html).not.toContain("warden setup go");
    expect(html).not.toContain("<th>Release fingerprint</th>");
    const org = versionHtml({ ...config, state: signedFold("o-abcdefghij"), stocked });
    expect(org).toContain("Coordinate removal and management-account cleanup");
    expect(org).not.toContain("upgrade --to");
  });

  it("Parameters groups by risk tier and marks security-critical controls with warning badge and danger styling", () => {
    const state = signedFold();
    const manifest: ParamsManifest = {
      time_boxed: ["GateBootstrap"],
      templates: new Map<
        string,
        ReadonlyMap<
          string,
          {
            class: "keeper" | "derived";
            effect: "widens" | "louder" | "quiets" | "narrows" | "neutral";
            public: boolean;
          }
        >
      >([
        [
          STACK_TEMPLATES.gate,
          new Map([
            ["GateBootstrap", { class: "keeper", effect: "widens", public: true }],
            ["PasskeySignIn", { class: "keeper", effect: "widens", public: true }],
          ]),
        ],
        [
          STACK_TEMPLATES.hub,
          new Map([
            ["OwnerEmail", { class: "keeper", effect: "widens", public: true }],
            ["FlowLogsSensor", { class: "keeper", effect: "louder", public: true }],
          ]),
        ],
      ]),
    };
    const html = paramsHtml({
      state,
      manifest,
      release: "a".repeat(64),
      intent: "intent-1",
      writableStacks: new Set(["gate", "hub"]),
    });

    const secIdx = html.indexOf("Security &amp; Sign-in");
    const scopeIdx = html.indexOf("Detection Scope");
    expect(secIdx).toBeGreaterThan(0);
    expect(scopeIdx).toBeGreaterThan(secIdx);
    expect(html).toContain('data-risk-tier="security"');
    expect(html).toContain("Security-critical");
    // Orange is a severity, so the badge is grey and "Change" is a normal button.
    expect(html).not.toContain("setting-change danger");
    // Read-only by default: forms sit inside closed <details>
    expect(html).toContain('<details class="param-change setting-change">');
  });

  it("Settings supports section tabs (/settings?tab=watching|alerts|defend|people|licence|waits) keeping each view compact", async () => {
    expect(parseSettingsTab("watching")).toBe("watching");
    expect(parseSettingsTab("alerts")).toBe("alerts");
    expect(parseSettingsTab("defend")).toBe("defend");
    expect(parseSettingsTab("people")).toBe("people");
    expect(parseSettingsTab("licence")).toBe("licence");
    expect(parseSettingsTab("waits")).toBe("exceptions");

    const state = signedFold();
    const full = settingsBody({
      state,
      access: { kind: "read" },
      pendingKeys: new Map(),
      journal: [],
      now_ms: NOW.getTime(),
      tab: null,
    });
    const alertsOnly = settingsBody({
      state,
      access: { kind: "read" },
      pendingKeys: new Map(),
      journal: [],
      now_ms: NOW.getTime(),
      tab: "alerts",
    });

    expect(alertsOnly).toContain("data-settings-tabs");
    expect(alertsOnly).toContain('href="/settings?tab=alerts" aria-current="page"');
    expect(alertsOnly).toContain('id="alerts"');
    expect(alertsOnly).not.toContain('id="watching"');
    expect(alertsOnly).not.toContain('id="people"');
    // With no tab, Settings is an index of short lines and holds no form.
    expect(full).toContain("data-settings-index");
    expect(full).not.toContain("setting-rows");

    // Route integration check via harness
    const h = await consoleHarness();
    h.clock.now = new Date(NOW);
    h.deps.authority = {
      fold: () => Promise.resolve(state),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    const res = await h.get(ALICE, "/settings?tab=alerts");
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="alerts"');
    expect(res.body).not.toContain("Make Warden better");
  });
});
