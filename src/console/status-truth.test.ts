import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { type ParamsManifest, STACK_TEMPLATES } from "../authority/kernel/kinds/install-params.js";
import { cycleId, ReceiptTally, serialiseReceipt } from "../lane/receipt.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { loadCatalog } from "../rules/catalog.js";
import { RULES } from "../rules/index.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { sentenceText } from "./model/cases.js";
import { liveAudit, ruleAudit } from "./model/live-audit.js";
import { run as foldLedger, K1, Ledger, newKey } from "./pages/__fixtures__/authority.js";
import { clustersPart } from "./pages/clusters.js";
import { integrityBlock } from "./pages/health.js";
import { renderOverview } from "./pages/overview.js";
import { buildRuleBook, renderRulesPage } from "./pages/rules.js";
import { footerOf } from "./routes/read.js";
import { auditScopeHtml, auditStatusHtml } from "./words/live-audit.js";
import { footWords, STATE_LINES } from "./words/verdict.js";

const stripHtml = (html: string): string =>
  html
    .replace(/<style[\s\S]*?<\/style>|<script[\s\S]*?<\/script>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();

const sha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const isoSeconds = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;

const BOOTSTRAP_MANIFEST: ParamsManifest = {
  time_boxed: ["GateBootstrap"],
  templates: new Map([
    [STACK_TEMPLATES.gate, new Map([["GateBootstrap", { class: "keeper", effect: "widens", public: true }]])],
  ]),
};

async function signedConsole(opts: {
  readonly defendDeployment?: () => Promise<null>;
  readonly liveBootstrapOpen?: boolean;
  readonly signedBootstrap?: "yes" | "no";
  readonly snapshotAgeMin?: number;
  readonly lastEventAgeMin?: number;
}) {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const folded = foldLedger(L);
  const defendLicense = {
    state: "valid" as const,
    features: ["defend"] as const,
    license: {
      license_id: "lic-test-001",
      plan: "defend",
      kid: "k-test-1",
      issued_at: "2026-09-01T00:00:00Z",
      not_before: "2026-09-01T00:00:00Z",
      expires_at: "2027-09-12T00:00:00Z",
      hub_account_id: null,
    } as never,
  };
  const state: FoldState =
    opts.signedBootstrap === undefined
      ? { ...folded, license: defendLicense }
      : {
          ...folded,
          license: defendLicense,
          trust: {
            ...folded.trust,
            adopted: folded.trust.adopted ?? {
              version: "0.2.0",
              release_sha256: "a".repeat(64),
              kernel_sha256: "b".repeat(64),
              trust: null,
              guards: null,
              fold_rules: [],
            },
          },
          install_records: {
            ...folded.install_records,
            params: [
              ...folded.install_records.params.filter((p) => !(p.stack === "gate" && p.name === "GateBootstrap")),
              {
                stack: "gate",
                name: "GateBootstrap",
                shown: opts.signedBootstrap,
                value_sha256: sha256(opts.signedBootstrap),
                by: null,
                until_ms: null,
              },
            ],
          },
        };
  const h = await consoleHarness();
  h.clock.now = new Date(NOW);
  const board = dashboardInput();
  h.deps.store.dashboard = () => Promise.resolve(board);
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
    paramsManifest: () => Promise.resolve(BOOTSTRAP_MANIFEST),
  };
  h.deps.license = () => Promise.resolve({ status: defendLicense, now: L.now() });
  if (opts.defendDeployment !== undefined) {
    h.deps.defendDeployment = opts.defendDeployment;
  }
  if (opts.liveBootstrapOpen !== undefined) {
    const liveVal = opts.liveBootstrapOpen ? "yes" : "no";
    h.deps.hubParameterStack = () =>
      Promise.resolve({
        retryAt: NOW.getTime() + 60_000,
        checks: {
          gate: { verified: true, createdMs: NOW.getTime() - 73 * 3_600_000, params: { GateBootstrap: liveVal } },
        },
      });
  }
  const snapAgeMs = (opts.snapshotAgeMin ?? 2) * 60_000;
  const snapAt = NOW.getTime() - snapAgeMs;
  const baseSnap = await new DemoScenario("quiet", { wall: () => snapAt }).snapshot();
  const lastEventAt =
    opts.lastEventAgeMin === undefined
      ? baseSnap.now.last_event_at
      : new Date(NOW.getTime() - opts.lastEventAgeMin * 60_000).toISOString();
  const snap = {
    ...baseSnap,
    at: new Date(snapAt).toISOString(),
    now: { ...baseSnap.now, last_event_at: lastEventAt },
    cases: [],
    plans: [],
    needs_you: [],
  };
  h.deps.live = {
    version: () => Promise.resolve("v1"),
    snapshot: () => Promise.resolve(snap),
  };
  return { h, board, state };
}

describe("cross-page status truth invariants", () => {
  it("distinguishes Defend never deployed from a read failure across every status-bearing page and /live.json", async () => {
    const { h } = await signedConsole({
      defendDeployment: () => Promise.resolve(null),
    });

    const pages = ["/", "/defend", "/install", "/install/reference/health", "/settings", "/ledger"] as const;
    for (const path of pages) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const txt = stripHtml(res.body);
      expect(txt, `${path} must never claim read failure for never-deployed Defend`).not.toContain(
        "Could not verify Defend deployment now",
      );
      expect(txt, `${path} must never say run defend on again`).not.toContain("Run warden defend on again");
      expect(txt, `${path} must never use internal deployment journal wording`).not.toContain("deployment journal");
    }

    const defendRes = await h.get(ALICE, "/defend");
    const defendTxt = stripHtml(defendRes.body);
    expect(defendTxt).toContain("Not deployed");
    expect(defendTxt).toContain("UTC");

    const liveRes = await h.get(ALICE, "/live.json");
    expect(liveRes.status).toBe(200);
    const live = JSON.parse(liveRes.body) as {
      defend?: { state: string; read_at: string };
    };
    expect(live.defend?.state).toBe("not_deployed");
    expect(live.defend?.read_at).toBe(NOW.toISOString());
  });

  it("surfaces an expired install window with its signed and live markers across Home, Install, Needs, Parameters, and /live.json", async () => {
    const { h } = await signedConsole({
      defendDeployment: () => Promise.resolve(null),
      liveBootstrapOpen: true,
      signedBootstrap: "no",
    });

    for (const path of [
      "/",
      "/install",
      "/install/reference/health",
      "/install/reference/parameters",
      "/settings",
      "/needs",
    ] as const) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const txt = stripHtml(res.body);
      // Every page says the one state, in the menu and in its first line or box, with the link to the whole story.
      const { lead, rest, act } = STATE_LINES.setup_access();
      expect(res.body.match(/data-rail-checks[^>]*>([^<]*)/)?.[1], path).toBe(footWords("check-install"));
      expect(txt, `${path} must say that the setup access is still on`).toContain(
        `${lead} ${sentenceText(rest)} ${act?.label}`,
      );
      expect(res.body, `${path} must link the parameter`).toContain(` href="${act?.href}">${act?.label}</a>`);
      // Home and Needs you stop there. The page behind the link, Health and Settings hold the times and the command.
      if (path === "/" || path === "/needs") continue;
      expect(txt, `${path} must surface the expiry`).toContain(new Date(NOW.getTime() - 3_600_000).toISOString());
      expect(txt, `${path} must show live yes and signed target no`).toContain("Signed no · running yes");
      expect(txt, `${path} must include close command`).toContain(
        `upgrade --to &quot;\${WARDEN_RELEASE:?Set WARDEN_RELEASE}&quot;`,
      );
    }

    const paramsRes = await h.get(ALICE, "/install/reference/parameters");
    const paramsTxt = stripHtml(paramsRes.body);
    expect(STATE_LINES.setup_access().act?.href).toBe("/install/reference/parameters#param-gate-GateBootstrap");
    expect(paramsRes.body).toContain('id="param-gate-GateBootstrap"');
    expect(paramsTxt).toContain("Differs from what you signed");
    expect(paramsTxt).not.toContain("reverts on its own");

    const liveRes = await h.get(ALICE, "/live.json");
    expect(liveRes.status).toBe(200);
    const live = JSON.parse(liveRes.body) as {
      now: { headline: string; state: string };
      counters: { needs_you: number };
      install_window: {
        live_open: boolean | null;
        live_marker: string | null;
        signed_open: boolean | null;
        read_at: string;
      };
    };
    expect(live.install_window.live_open).toBe(false);
    expect(live.install_window.live_marker).toBe("yes");
    expect(live.install_window.signed_open).toBe(false);
    expect(live.install_window.read_at).toBe(NOW.toISOString());
    expect(live.counters.needs_you).toBeGreaterThan(0);
    expect(live.now.headline).not.toBe("Warden is watching");
  });

  it("reports Receiving with count and time for a receiving Region and a live rule with 169 hits, never Not yet receiving", () => {
    const started = NOW.getTime() - 60_000;
    const tally = new ReceiptTally(cycleId(started, "22222222"), started);
    tally.received(169, 2_000);
    tally.persisted(169);
    tally.accepted("111111111111", "us-east-1", isoSeconds(NOW.getTime() - 30_000), "ec2.amazonaws.com");
    for (let i = 0; i < 169; i++) tally.hit("LR-11");
    const receipt = serialiseReceipt(tally.finish(NOW.getTime() - 10_000));
    const scope = {
      status: "folded",
      degraded: null,
      install: { hub_account_id: "111111111111" },
      genesis: { hub: { home_region: "us-east-1" } },
      policy: {
        "scope.regions": { mode: "only", regions: ["us-east-1"] },
      },
    } as unknown as FoldState;
    const audit = liveAudit({ now_ms: NOW.getTime(), receipts: [receipt], latency: [] }, NOW.getTime(), scope);
    const lr11 = ruleAudit(audit, "LR-11", 169);
    expect(lr11.available).toBe(true);
    expect(lr11.receiving).toBe(true);
    expect(lr11.hits).toBe(169);
    expect(lr11.statusText).toContain("Receiving (169 events, last at ");
    expect(lr11.statusText).not.toContain("Not yet receiving");

    const scopes = auditScopeHtml(audit);
    expect(scopes).toContain("Receiving (1 event, last at ");
    expect(scopes).not.toContain("Not yet receiving");
    expect(auditStatusHtml(audit)).not.toContain("Not yet receiving");
  });

  it("marks /live.json stale with live:false, non-zero needs_you, and full provenance on a 31-minute-old snapshot", async () => {
    const { h } = await signedConsole({
      defendDeployment: () => Promise.resolve(null),
      snapshotAgeMin: 31,
      lastEventAgeMin: 54,
    });

    const liveRes = await h.get(ALICE, "/live.json");
    expect(liveRes.status).toBe(200);
    const live = JSON.parse(liveRes.body) as {
      live: boolean;
      stale: boolean;
      snapshot_at: string;
      snapshot_age_s: number;
      last_event_at: string | null;
      last_event_age_s: number | null;
      now: { state: string; headline: string };
      counters: { needs_you: number };
      lane: { state: string; last_cycle_at: string | null; incomplete: boolean };
      forwarding: { receiving_regions: number; total_regions: number };
      defend: { state: string; read_at: string };
      install_window: {
        live_open: boolean | null;
        live_marker: string | null;
        signed_open: boolean | null;
        read_at: string;
      };
    };
    expect(live.stale).toBe(true);
    expect(live.live).toBe(false);
    expect(live.snapshot_age_s).toBeGreaterThanOrEqual(31 * 60);
    expect(live.last_event_age_s).toBeGreaterThanOrEqual(54 * 60);
    expect(live.counters.needs_you).toBeGreaterThan(0);
    expect(live.now.state).not.toBe("watching");
    expect(live.now.headline).not.toBe("Warden is watching");
    expect(live.lane).toBeDefined();
    expect(live.forwarding).toBeDefined();
    expect(live.defend.read_at).toBe(NOW.toISOString());
    expect(live.install_window.read_at).toBe(NOW.toISOString());
  });

  it("never prints watched from AWS only when 0 of N clusters are watched from AWS", () => {
    const base = dashboardInput();
    const board = DashboardInput.parse({
      ...base,
      coverage: {
        ...base.coverage,
        clusters: [0, 3],
        clusters_from_aws: [0, 3],
        cluster_rows: [
          {
            account: "111111111111",
            region: "us-east-1",
            name: "prod-a",
            observation: "aws",
            observed_from_aws: false,
            inside_reason: "NoInClusterReader",
          },
          {
            account: "111111111111",
            region: "us-east-1",
            name: "prod-b",
            observation: "aws",
            observed_from_aws: false,
            inside_reason: "NoInClusterReader",
          },
          {
            account: "111111111111",
            region: "us-east-1",
            name: "prod-c",
            observation: "aws",
            observed_from_aws: false,
            inside_reason: "NoInClusterReader",
          },
        ],
        receipts: [
          ...base.coverage.receipts,
          {
            collector: "eks",
            account: "111111111111",
            region: "us-east-1",
            cluster: "prod-a",
            status: "FAILED",
            reason: "AccessDenied",
          },
        ],
      },
    });

    const clusterTxt = stripHtml(clustersPart(board));
    expect(clusterTxt).toContain("0 of 3 clusters watched (not yet read from AWS)");
    expect(clusterTxt).not.toContain("watched from AWS only");

    const overviewTxt = stripHtml(renderOverview({ board, manifest: null, now: NOW }).body);
    expect(overviewTxt).toContain("0 of 3 clusters watched (not yet read from AWS)");
    expect(overviewTxt).not.toContain("watched from AWS only");
  });

  it("rejects plain GET on POST-only action routes with 405 Allow: POST instead of 200 Not recorded", async () => {
    const { h } = await signedConsole({
      defendDeployment: () => Promise.resolve(null),
    });

    const res = await h.get(ALICE, "/runs/request");
    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe("POST");
    const txt = stripHtml(res.body);
    expect(txt).toContain("Nothing was sent");
    expect(res.body).toContain('href="/runs"');
    expect(txt).not.toContain("sign-in ended");
    expect(txt).not.toContain("Not recorded");
    expect(txt).not.toContain("Draft");
  });

  it("never prints verified next to 0 records, aligns position 0 as 1 record (positions 0..0), and never prints 0000000 policy hash", () => {
    const zeroDetail = {
      runs: [
        {
          started: NOW.toISOString(),
          sealed_at: NOW.toISOString(),
          integrity: {
            rc: { length: 0, verified: true },
            authority: { seq: 0, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 1 },
            defend: null,
            witness: null,
          },
        },
      ],
    } as never;
    const block = stripHtml(integrityBlock(zeroDetail, false));
    expect(block).toContain("Record chain: 0 records (nothing to verify yet)");
    expect(block).not.toMatch(/0 records?\s+verified|verified,\s*0 records?/i);
    expect(block).toContain("Approvals and settings: 1 record verified (positions 0..0)");

    const base = dashboardInput();
    const zeroFooterBoard = DashboardInput.parse({
      ...base,
      footer: {
        ...base.footer,
        policy_hash: "0".repeat(64),
        policy_git_sha: "0".repeat(40),
      },
    });
    const footer = footerOf(zeroFooterBoard);
    expect(footer?.policy).toBe("none signed yet");
    expect(footer?.policy).not.toContain("0000000");
  });

  it("keeps rules that raised open findings on the full scan Live with Evaluated count even when later change checks skip them", () => {
    const base = dashboardInput();
    const openFinding = base.findings.find((f) => f.state !== "RESOLVED" && f.state !== "SUPPRESSED");
    if (openFinding === undefined) throw new Error("missing open finding in dashboard fixture");
    const ruleId = openFinding.rule_id;
    const fullAt = NOW.getTime() - 4 * 3600_000;
    const changeAt = NOW.getTime() - 30 * 60_000;
    const book = buildRuleBook({
      now_ms: NOW.getTime(),
      catalog: loadCatalog(),
      registry: RULES,
      laneWhat: {},
      board: base,
      runs: [
        {
          at_ms: changeAt,
          kind: "change_check",
          run_id: "01M7SYJETSASMSJVKWVV4YX002",
          rules: [
            {
              rule: ruleId,
              version: "1.0.0",
              source: "warden",
              ms: 0,
              checks: [
                {
                  id: ruleId,
                  outcome: "skipped",
                  unobserved_scopes: 0,
                  findings_new: 0,
                  findings_open: 0,
                },
              ],
            },
          ],
        },
        {
          at_ms: fullAt,
          run_id: base.run.run_id,
          rules: [
            {
              rule: ruleId,
              version: "1.0.0",
              source: "warden",
              ms: 15,
              checks: [
                {
                  id: ruleId,
                  outcome: "ran",
                  unobserved_scopes: 0,
                  findings_new: 1,
                  findings_open: 1,
                },
              ],
            },
          ],
        },
      ],
      lane: [],
      live: { kind: "none" },
      fold: null,
      packs: [],
    });
    const row = book.rows.find((r) => r.id === ruleId);
    expect(row).toBeDefined();
    expect(row?.status).toBe("live");
    expect(row?.fullScanOpen).toBeGreaterThan(0);
    expect(row?.changeCheckLast?.outcome).toBe("skipped");

    const html = renderRulesPage(book, new URLSearchParams(), false).body;
    const tr = html.match(new RegExp(`<tr><th scope="row"><code>${ruleId}</code></th>.*?</tr>`, "s"))?.[0] ?? "";
    expect(tr).not.toContain("Unavailable");
    expect(tr).not.toContain("Not evaluated");
    expect(tr).toContain("Full scan: Evaluated (");
    expect(tr).toContain("Not run (outside change scope)");
    expect(tr).toContain(`rule=${encodeURIComponent(ruleId)}`);
  });
});
