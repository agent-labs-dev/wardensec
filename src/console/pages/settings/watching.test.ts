import { describe, expect, it } from "vitest";
import { fold } from "../../../authority/kernel/fold.js";
import { projectedMonthlyCost } from "../../../authority/kernel/policykeys/cost.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { CHECKS, type CheckAnswer } from "../../../checks/catalogue.js";
import { AccountReads } from "../../../model/account-reads.js";
import { ECS_NOT_THERE_HEADING, ECS_NOT_THERE_LINES } from "../../../model/hosting-words.js";
import { DASH_ACCT_A, DASH_ACCT_B, DASH_ACCT_C, dashboardInput } from "../../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../../render/dashboard.js";
import { DashboardInput } from "../../../render/dashboard-types.js";
import { escHtml } from "../../../render/html-escape.js";
import { declaredLinesOf } from "../../../run/digest.js";
import { regionClusterScopeHash } from "../../../run/scope-policy.js";
import { keeperId, Ledger, newKey } from "../../../testing/authority-ledger.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { POLICY_DRAFT_ACTION, readPolicyForm } from "../../authority/policy-form.js";
import { WATCHING_WORDS as W } from "../../words/settings.js";
import { SECTION_ROWS, sectionOf } from "./state.js";
import {
  ADVISORIES_CHECK_ACTION,
  ADVISORIES_CHECK_FORM,
  monthlyUsd,
  noBoardNotice,
  notOpenLines,
  trailOf,
  usdWords,
  WATCHING_CHECK_ACTION,
  WATCHING_CHECK_FORM,
  WATCHING_GROUPS,
  type WatchingInput,
  watchingParts,
} from "./watching.js";

// (5.2 item 1; 4.3 to 4.5): Settings › Watching. Accounts, Regions and Clusters with what the last run read (the
// Coverage and Clusters pages' facts, said once), the access-entry step per cluster, CloudTrail read only, the network
// sensor and the budgets with their dollar lines, the schedule with Pause, and the detection rows grouped. The
// install's own account and Warden's own cluster are fixed; a narrowed one is skipped, never removed.

const K1 = keeperId(1);
const OWN = `arn:aws:eks:us-east-1:${DASH_ACCT_A}:cluster/home`;
const WEB = `arn:aws:eks:us-west-2:${DASH_ACCT_B}:cluster/web`;
const NOW = Date.UTC(2026, 9, 22, 9, 0, 0);

function board(): DashboardInput {
  const input = dashboardInput();
  input.coverage.cluster_rows = [
    {
      account: DASH_ACCT_A,
      region: "us-east-1",
      name: "home",
      observation: "resident",
      observed_from_aws: true,
      inside_read_at: "2026-10-22T06:00:00Z",
    },
    {
      account: DASH_ACCT_B,
      region: "us-west-2",
      name: "web",
      observation: "aws",
      observed_from_aws: true,
      inside_reason: "NoInClusterReader",
    },
    {
      account: DASH_ACCT_C,
      region: "eu-west-1",
      name: "batch",
      observation: "aws",
      observed_from_aws: false,
      inside_reason: "NoInClusterReader",
    },
  ];
  input.coverage.clusters = [1, 3];
  input.coverage.clusters_from_aws = [2, 3];
  return sweepDashboardInput(DashboardInput.parse(input));
}

const input = (over: Partial<WatchingInput> = {}): WatchingInput => ({
  policy: { ...POLICY_DEFAULTS },
  board: board(),
  hubAccount: DASH_ACCT_A,
  ownCluster: OWN,
  trail: { shown: "aws-cloudtrail-logs-org", record: null },
  pause: null,
  steps: null,
  check: null,
  checkable: true,
  access: { kind: "keeper", intent: "tok" },
  checkIntent: "chk",
  now_ms: NOW,
  ...over,
});

const answer = (over: Partial<CheckAnswer> = {}): CheckAnswer => ({
  check: "eks_access_entries",
  status: "needed",
  source: "aws",
  at: "2026-10-22T08:00:00.000Z",
  seen_at: "2026-10-22T06:04:00.000Z",
  items: [
    { subject: `${DASH_ACCT_A}/us-east-1/home`, status: "done", reason: "mode_api" },
    { subject: `${DASH_ACCT_B}/us-west-2/web`, status: "needed", reason: "mode_config_map" },
  ],
  ...over,
});

const rowOf = (html: string, name: string): string => {
  const at = html.indexOf(`data-cluster="${name}"`);
  return at < 0 ? "" : html.slice(at, html.indexOf("</tr>", at));
};
const accountRow = (html: string, id: string): string => {
  const at = html.indexOf(`data-account="${id}"`);
  return at < 0 ? "" : html.slice(at, html.indexOf("</tr>", at));
};

describe("the clusters group on an ECS install", () => {
  it("says Warden runs in none of them and offers no access-entry check, and keeps both on EKS", () => {
    const eks = watchingParts(input())["w-clusters"];
    const ecs = watchingParts(input({ hosting: "ecs" }))["w-clusters"];
    expect(eks).toContain(escHtml(W.from_aws));
    expect(eks).toContain(escHtml(CHECKS.eks_access_entries.why));
    expect(ecs).toContain(escHtml(W.ecs_from_aws));
    expect(ecs).not.toContain(escHtml(W.from_aws));
    expect(ecs).not.toContain(escHtml(CHECKS.eks_access_entries.why));
  });
});

describe("the Watching section's groups", () => {
  it("places every Watching row in one group in order and keeps SECTION_ROWS in step", () => {
    expect(WATCHING_GROUPS.map((g) => g.id)).toEqual([
      "w-accounts",
      "w-regions",
      "w-clusters",
      "w-cloudtrail",
      "w-recon",
      "w-network",
      "w-schedule",
      "w-budgets",
      "w-checks",
      // This list changed: Advisory knowledge and Software lists from Inspector.
      "w-knowledge",
      "w-lists",
      "w-matters",
      "w-depth",
      "w-unread",
    ]);
    const keys = WATCHING_GROUPS.flatMap((g) => g.keys);
    expect(new Set(keys).size).toBe(keys.length);
    expect(SECTION_ROWS.watching).toEqual(keys);
    for (const k of keys) expect(sectionOf(POLICY_KEY_TABLE[k] as never), k).toBe("watching");
    expect(WATCHING_GROUPS.find((g) => g.id === "w-checks")?.keys).toEqual([
      "rules.packs",
      "detectors.packs",
      "rules.status",
      "rules.shadow_days",
      "rules.precision_bar",
      "rules.min_reviews",
      "vulns.ami_max_age_days",
      "vulns.image_max_age_days",
    ]);
    expect(WATCHING_GROUPS.find((g) => g.id === "w-knowledge")?.keys).toEqual(["intel.advisories.fetch"]);
    expect(WATCHING_GROUPS.find((g) => g.id === "w-lists")?.keys).toEqual([
      "intel.advisories.sbom_export",
      "intel.advisories.sbom_admin_account",
    ]);
    expect(WATCHING_GROUPS.find((g) => g.id === "w-depth")?.keys).toEqual([
      "kubernetes.configmap_values",
      "guardduty.optional_protections",
      "guardduty.empty_region_exceptions",
      "revocations",
    ]);
  });
});

describe("Watching › Accounts and Regions", () => {
  it("shows signed scope independently of a legacy board's account list and receipts", () => {
    const html = watchingParts(
      input({ policy: { ...POLICY_DEFAULTS, "scope.accounts": { mode: "except", accounts: [DASH_ACCT_C] } } }),
    )["w-accounts"];
    expect(accountRow(html, DASH_ACCT_A)).toContain(W.scope_hub);
    expect(accountRow(html, DASH_ACCT_B)).toContain(W.scope_allowed);
    expect(accountRow(html, DASH_ACCT_C)).toContain(W.scope_excluded);
    for (const id of [DASH_ACCT_A, DASH_ACCT_B, DASH_ACCT_C]) {
      expect(accountRow(html, id)).toContain(W.account_breakdown_missing);
      expect(accountRow(html, id)).not.toContain(W.account_unknown);
      expect(accountRow(html, id)).toContain(W.last_full_unknown);
      expect(accountRow(html, id)).not.toContain(`>${W.watched}<`);
    }
  });

  it("shows signed accounts absent from the board without inferring observed coverage", () => {
    const only = { mode: "only", accounts: [DASH_ACCT_A, "999988887777"] };
    const html = watchingParts(input({ policy: { ...POLICY_DEFAULTS, "scope.accounts": only } }))["w-accounts"];
    expect(accountRow(html, only.accounts[1] as string)).toContain(W.account_breakdown_missing);
    expect(accountRow(html, DASH_ACCT_B)).toContain(W.scope_excluded);
    expect(noBoardNotice(null)).toContain(escHtml(W.no_board));
    expect(noBoardNotice(input().board)).toBe("");
  });

  it("shows the known interval and actual scope without calling stale or partial coverage watched", () => {
    const b = board();
    const lastFull = { started: b.run.started, finished: b.run.finished };
    const projected = {
      account: DASH_ACCT_A,
      planned: 3,
      completed: 3,
      global: true,
      regions: ["us-east-1"],
      result: "complete",
      last_full: lastFull,
    } as const;
    const render = (result: "complete" | "partial", accountsFreshness: "current" | "late") => {
      const accountReads = AccountReads.parse({
        v: 2,
        generation: 1,
        total_accounts: 1,
        scope_hash: regionClusterScopeHash(undefined, undefined),
        rows: [{ ...projected, result, completed: result === "partial" ? 2 : 3 }],
      });
      return accountRow(watchingParts(input({ board: b, accountReads, accountsFreshness }))["w-accounts"], DASH_ACCT_A);
    };
    expect(render("complete", "current")).toContain(`>${W.watched}<`);
    expect(render("complete", "late")).toContain(W.account_stale);
    const partial = render("partial", "current");
    expect(partial).toContain(W.account_partial);
    expect(partial).not.toContain(`>${W.watched}<`);
    expect(partial).toContain("2 of 3 service checks completed");
    expect(partial).toContain("Global services, us-east-1");
    expect(partial).toContain(`datetime="${lastFull.started}"`);
    expect(partial).toContain(`datetime="${lastFull.finished}"`);
  });

  it("says one refused try of the advisory fetch as one try", () => {
    const at = NOW - 6 * 60_000;
    const status = {
      last_fetch_ms: null,
      source: "wardensec_ai" as const,
      delegation_until_ms: null,
      failing_since_ms: at,
      last_error: "rejected" as const,
      last_attempt_ms: at,
      mode: "live" as const,
      rejected: { kind: "delegation" as const, check: "delegation_key" as const, since_ms: at },
    };
    const advisories = { status, checkable: true, intent: null, note: null };
    const html = watchingParts(input({ advisories }))["w-knowledge"];
    expect(html).toContain("Warden tried to fetch the advisory list once, at");
    expect(html).not.toContain("each time");
    // Inverted: a second try keeps "every 15 minutes since …; each time".
    const twice = { ...advisories, status: { ...status, last_attempt_ms: at + 15 * 60_000 } };
    expect(watchingParts(input({ advisories: twice }))["w-knowledge"]).toContain("each time");
  });

  it("distinguishes absent and unavailable coverage", () => {
    const html = watchingParts(input({ board: null }))["w-accounts"];
    expect(accountRow(html, DASH_ACCT_A)).toContain(W.scope_hub);
    expect(accountRow(html, DASH_ACCT_A)).toContain(W.no_scan_yet);
    const unavailable = watchingParts(input({ board: null, boardUnread: true }))["w-accounts"];
    expect(accountRow(unavailable, DASH_ACCT_A)).toContain(W.account_unavailable);
    expect(accountRow(unavailable, DASH_ACCT_A)).not.toContain(W.no_scan_yet);
  });

  it("says how many regions the last run read and which did not complete", () => {
    const html = watchingParts(input())["w-regions"];
    // With a gap the accounts' sentence says how many regions were read; this part names where reads fell short.
    expect(html).not.toContain(escHtml(W.ratio("regions", 16, 17)));
    expect(html).toContain("eu-west-1");
  });

  it("dates the newest regional read and keeps the full-scan gaps separate", () => {
    const full = board();
    full.run.finished = "2026-10-22T06:00:00Z";
    const change = board();
    change.run.started = "2026-10-22T07:00:00Z";
    change.run.finished = "2026-10-22T07:10:00Z";
    change.coverage.receipts = [
      {
        collector: "cloudtrail",
        account: DASH_ACCT_A,
        region: "us-west-2",
        status: "PARTIAL",
        reason: "ReadFailed",
      },
    ];
    const parts = watchingParts(input({ board: full, changeBoard: change }));
    expect(parts["w-regions"]).toContain("2026-10-22T07:10:00Z");
    expect(parts["w-regions"]).toContain("us-west-2");
    expect(parts["w-regions"]).not.toContain("eu-west-1");
    expect(parts["w-unread"]).toContain("Full scan of");
  });

  // a service not open is named beside the ratio, not as a region that did not complete.
  it("names the services not open from this install beside the ratio, by collector and region count", () => {
    const b = board();
    for (const region of ["us-east-1", "us-west-2"])
      b.coverage.receipts.push({
        collector: "dataservices",
        account: DASH_ACCT_A,
        region,
        status: "OK",
        not_open: ["mq"],
      });
    const html = watchingParts(input({ board: b }))["w-regions"];
    expect(notOpenLines(b)).toEqual([W.not_open(["us-east-1", "us-west-2"], ["mq"])]);
    expect(html).toContain(
      escHtml("Amazon MQ not read in 2 regions (us-east-1 and us-west-2): the egress proxy refused"),
    );
    expect(DashboardInput.safeParse(b).success).toBe(true);
  });

  // a host with no address (MemoryDB in ap-northeast-3) is its own sentence, with no re-render told.
  it("names a service whose host has no address apart from a refused one, and asks for no change", () => {
    const b = board();
    b.coverage.receipts.push(
      {
        collector: "dataservices",
        account: DASH_ACCT_A,
        region: "ap-northeast-3",
        status: "OK",
        unresolved: ["memorydb"],
      },
      { collector: "dataservices", account: DASH_ACCT_A, region: "us-east-1", status: "OK", not_open: ["mq"] },
    );
    expect(notOpenLines(b)).toEqual([
      W.not_open(["us-east-1"], ["mq"]),
      W.unresolved(["ap-northeast-3"], ["memorydb"]),
    ]);
    expect(W.unresolved(["ap-northeast-3"], ["memorydb"])).not.toContain("Re-render");
    expect(W.unresolved(["ap-northeast-3"], ["memorydb"])).toContain("MemoryDB not read in 1 region (ap-northeast-3)");
    expect(W.unresolved(["ap-northeast-3"], ["memorydb"])).toContain("has no address");
    expect(DashboardInput.safeParse(b).success).toBe(true);
  });
});

describe("Watching › Clusters", () => {
  it("one row per cluster: Warden's own fixed, a narrowed one skipped, and what the last run read", () => {
    const html = watchingParts(
      input({ policy: { ...POLICY_DEFAULTS, "scope.clusters": { mode: "only", clusters: [OWN] } } }),
    )["w-clusters"];
    expect(rowOf(html, "home")).toContain(W.fixed_cluster);
    expect(rowOf(html, "web")).toContain(W.skipped);
    expect(rowOf(html, "batch")).toContain(W.skipped);
    expect(rowOf(html, "web")).toContain(escHtml("read — "));
    expect(rowOf(html, "batch")).toContain(escHtml("not confirmed"));
    expect(html).toContain("<th>Seen from AWS</th>");
    expect(html).toContain("<th>In-cluster checks</th>");
    // The digest's ratio, once.
    expect(html).toContain(escHtml("2 of 3 watched from AWS · Warden runs inside 1 of 3"));
  });

  it("shows only dated access-entry evidence per cluster", () => {
    const html = watchingParts(
      input({
        steps: {
          at_ms: Date.UTC(2026, 9, 22, 7, 0, 0),
          steps: [{ check: "eks_access_entries", subject: WEB, reason: "mode_config_map" }],
        },
      }),
    )["w-clusters"];
    expect(rowOf(html, "web")).toContain(escHtml(W.step_reason.mode_config_map));
    expect(rowOf(html, "web")).toContain(
      'href="https://us-west-2.console.aws.amazon.com/eks/home?region=us-west-2#/clusters"',
    );
    expect(rowOf(html, "web")).toContain("07:00 UTC");
    expect(rowOf(html, "web")).not.toContain("No step needed");
    // No step reported for this cluster: the mode is said unreported, with what it means for how it is read.
    expect(rowOf(html, "home")).toContain(escHtml(W.mode_unreported_inside));
    expect(rowOf(html, "home")).not.toContain(">Not known<");
    const none = watchingParts(input({ steps: { at_ms: Date.UTC(2026, 9, 22, 7, 0, 0), steps: [] } }))["w-clusters"];
    expect(rowOf(none, "web")).toContain(escHtml(W.mode_unreported_by_cause.aws_only_non_resident));
    expect(rowOf(none, "web")).not.toContain("until an access entry lets Warden in");
    expect(rowOf(none, "web")).not.toContain("select it when setting up Watch");
    expect(rowOf(html, "home")).not.toContain("07:00 UTC");
    // With no journal the gate has said nothing yet, and the row says so rather than "no step".
    expect(rowOf(watchingParts(input())["w-clusters"], "web")).toContain(W.gate_unread);
  });

  it("offers the read-only Check to an approver and shows its answer per cluster", () => {
    const keeper = watchingParts(input({ check: answer() }))["w-clusters"];
    expect(keeper).toContain(`action="${WATCHING_CHECK_ACTION}"`);
    expect(keeper).toContain('name="intent" value="chk"');
    expect(rowOf(keeper, "home")).toContain(W.mode_ok);
    expect(rowOf(keeper, "web")).toContain(escHtml(W.step_reason.mode_config_map));
    expect(keeper).toContain('datetime="2026-10-22T08:00:00.000Z"');
    const viewer = watchingParts(input({ access: { kind: "read" }, checkIntent: null }))["w-clusters"];
    expect(viewer).not.toContain(WATCHING_CHECK_ACTION);
    expect(watchingParts(input({ checkable: false }))["w-clusters"]).toContain(W.cannot_check);
    expect(watchingParts(input({ checkFailed: true }))["w-clusters"]).toContain(W.no_answer);
  });

  it("keeps the terminal commands behind one Details, every one a read", () => {
    const html = watchingParts(input())["w-clusters"];
    expect(html.match(/<details/g)?.length).toBe(1);
    const commands = [...html.matchAll(/<(?:pre|code)[^>]*>([^<]*)<\/(?:pre|code)>/g)].map((m) => m[1] ?? "");
    expect(commands.some((c) => c.startsWith("aws eks describe-cluster"))).toBe(true);
    for (const c of commands) expect(c, c).not.toMatch(/\b(update|put|create|delete|attach|detach|modify|associate)-/);
  });

  it("escapes an estate's cluster names", () => {
    const b = board();
    const rows = (b.coverage.cluster_rows ?? []).map((r, i) => (i === 1 ? { ...r, name: "<img src=x>" } : r));
    const html = watchingParts(
      input({ board: DashboardInput.parse({ ...b, coverage: { ...b.coverage, cluster_rows: rows } }) }),
    )["w-clusters"];
    expect(html).not.toContain("<img");
    expect(html).toContain(escHtml("<img src=x>"));
  });
});

describe("Watching › CloudTrail, Network sensor, Schedule and Budgets", () => {
  it("shows the trail, signed or found at setup, with Change linking to its Install › Parameters form", () => {
    const html = watchingParts(input({ paramRows: new Set(["hub.TrailLogGroupName"]) }))["w-cloudtrail"];
    expect(html).toContain("Setup found CloudTrail delivery configured to <code>aws-cloudtrail-logs-org</code>.");
    expect(html).toContain("Warden did not check that the trail is logging.");
    expect(html).not.toContain("<form");
    expect(html).toContain(escHtml(W.trail_change));
    expect(html).toContain("ApprovedTrailLogGroupArn");
    expect(html).toContain("wardensec-base-deploy");
    expect(html).toContain('href="/install/reference/parameters#param-hub-TrailLogGroupName"');
    const signed = watchingParts(input({ trail: { shown: null, record: "c".repeat(64) } }))["w-cloudtrail"];
    expect(signed).toContain(W.trail_signed);
    expect(signed).toContain('href="/install/reference/parameters#parameters">View parameter status</a>');
    const recon = { read: false, value: null, origin: { kind: "genesis" as const, signer: null } };
    const missing = watchingParts(input({ recon, paramRows: new Set(["hub.TrailLogGroupName"]) }))["w-recon"];
    expect(missing).toContain('href="/install/reference/parameters#parameters">View parameter status</a>');
    expect(missing).not.toContain("param-hub-ReconEnabled");
    const available = watchingParts(input({ recon, paramRows: new Set(["hub.ReconEnabled"]) }))["w-recon"];
    expect(available).toContain('href="/install/reference/parameters#param-hub-ReconEnabled">Change</a>');
    expect(signed).toContain("cccccccccccccccc");
    expect(watchingParts(input({ trail: null }))["w-cloudtrail"]).toContain(W.trail_unread);
  });

  // The row links the hub stack's parameter, so the value it shows is the hub's: an org stack's record of the same
  // name is another stack's value, never the hub trail.
  it("reads the trail from the hub stack only", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s0 = fold(L.input(), L.now());
    const p = (stack: string, shown: string, by: string | null) =>
      ({ stack, name: "TrailLogGroupName", value_sha256: "1".repeat(64), shown, by, until_ms: null }) as const;
    const state = {
      ...s0,
      install_records: {
        ...s0.install_records,
        params: [p("org", "org-group", "d".repeat(64)), p("hub", "hub-group", null)],
      },
    } as typeof s0;
    expect(trailOf(state, null)).toEqual({ shown: null, record: null });
    const hubSigned = {
      ...state,
      install_records: {
        ...state.install_records,
        params: [...state.install_records.params, p("hub", "hub-signed", "e".repeat(64))],
      },
    } as typeof s0;
    expect(trailOf(hubSigned, null)).toBeNull();
    expect(trailOf(hubSigned, [{ record_sha256: "e".repeat(64), outcome: "refused" }])).toBeNull();
    expect(
      trailOf(
        {
          ...hubSigned,
          install_records: {
            ...hubSigned.install_records,
            params: hubSigned.install_records.params.filter((x) => x.shown !== "hub-group"),
          },
        },
        [{ record_sha256: "e".repeat(64), outcome: "applied" }],
      ),
    ).toEqual({
      shown: "hub-signed",
      record: "e".repeat(64),
    });
  });

  it("prices the network sensor and every budget by the kernel's own projection", () => {
    const on = { on: true, regions: ["us-east-1"], max_gb_per_run: 10 };
    const off = { ...on, on: false };
    const usd =
      (projectedMonthlyCost({ key: "sensors.flowlogs", value: on }) -
        projectedMonthlyCost({ key: "sensors.flowlogs", value: off })) /
      1e6;
    expect(monthlyUsd("sensors.flowlogs", on)).toBeCloseTo(usd, 6);
    expect(monthlyUsd("sensors.flowlogs", on)).toBeCloseTo(10.5, 6);
    expect(monthlyUsd("sensors.flowlogs", off)).toBe(0);
    expect(usdWords(10.5)).toBe("$10.50");
    expect(watchingParts(input({ policy: { ...POLICY_DEFAULTS, "sensors.flowlogs": on } }))["w-network"]).toContain(
      "$10.50",
    );
    expect(
      watchingParts(input({ policy: { ...POLICY_DEFAULTS, "sensors.flowlogs": on }, noFlowLogBucket: true }))[
        "w-network"
      ],
    ).toContain("No flow-log bucket");
    // Off, the sensor costs nothing: said so, never as a ceiling of $0.00.
    const sensorOff = watchingParts(input({ policy: { ...POLICY_DEFAULTS, "sensors.flowlogs": off } }))["w-network"];
    expect(sensorOff).not.toContain("At most $0.00");
    expect(sensorOff).toContain("No charge while it is off.");
    const budgets = watchingParts(input())["w-budgets"];
    // A per-run limit is said in its own unit first, then what a month of runs can reach.
    expect(budgets).toContain(escHtml(W.per_run(20, "$0.10", "$21.00")));
    expect(monthlyUsd("budget.api_calls_per_account", 25000)).toBeNull();
    // W36: what costs nothing is said once, naming every such budget.
    expect(budgets.split("not a charge").length - 1).toBe(1);
    expect(budgets).toContain("Most AWS calls per account in a run");
  });

  it("offers Pause for 1 hour to 7 days as signed changes an approver reviews, and Resume during a pause", () => {
    const html = watchingParts(input())["w-schedule"];
    expect(html).toContain(`action="${POLICY_DRAFT_ACTION}"`);
    const values = [...html.matchAll(/<option value="([^"]+)"/g)].map((m) => (m[1] ?? "").replaceAll("&quot;", '"'));
    expect(values).toHaveLength(5);
    for (const v of values) {
      const read = readPolicyForm(new URLSearchParams({ key: "scan.paused", op: "set", v, note: "x" }));
      const value = read?.change.value as Readonly<Record<string, Json>> | undefined;
      const until = Date.parse(String(value?.until));
      expect(until - NOW).toBeGreaterThanOrEqual(3600_000);
      expect(until - NOW).toBeLessThanOrEqual(7 * 86_400_000);
    }
    const paused = watchingParts(input({ pause: { until_ms: NOW + 3600_000, by: "AB" } }))["w-schedule"];
    expect(paused).toContain("Paused by AB until 22 Oct 2026, 10:00 UTC.");
    expect(paused).toContain('name="v" value="null"');
    expect(
      readPolicyForm(new URLSearchParams({ key: "scan.paused", op: "set", v: "null", note: "x" }))?.change.value,
    ).toBeNull();
    const viewer = watchingParts(input({ access: { kind: "read" } }))["w-schedule"];
    expect(viewer).not.toContain("<form");
  });
});

describe("Watching › What the last run could not read", () => {
  // The board's config lines told a reader to edit config or redeploy; every setting is a signed console row now, so
  // they are not repeated here.
  it("carries the Coverage page's facts once: reads that did not complete and what is not measured", () => {
    const b = board();
    const html = watchingParts(input())["w-unread"];
    expect(html).toContain("2 reads did not complete.");
    for (const line of b.declared_lines) expect(html).toContain(escHtml(line));
    for (const line of b.config_lines) expect(html).not.toContain(escHtml(line));
    expect(html).not.toContain("accounts read");
  });
});

async function harness(calls: string[], reply: CheckAnswer | null | "throw") {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.store.dashboard = () => Promise.resolve(board());
  h.deps.gateSteps = () =>
    Promise.resolve({ at_ms: L.t, steps: [{ check: "eks_access_entries", subject: WEB, reason: "cluster_unread" }] });
  h.deps.checks = (check) => {
    calls.push(check);
    return reply === "throw" ? Promise.reject(new Error("down")) : Promise.resolve(reply);
  };
  return h;
}

describe("Settings on an ECS install", () => {
  it("lists under Not checked by this release what Warden's own runtime lacks on ECS, and an EKS install's list is unchanged", async () => {
    const withLines = (lines: string[]) => () =>
      Promise.resolve(DashboardInput.parse({ ...board(), declared_lines: lines }));
    const ecs = await harness([], null);
    ecs.deps.config = { ...ecs.deps.config, hosting: "ecs" };
    ecs.deps.store.dashboard = withLines(declaredLinesOf([], "ecs"));
    const page = (await everySection(ecs, ALICE)).body;
    expect(page).toContain(escHtml(ECS_NOT_THERE_HEADING));
    for (const line of ECS_NOT_THERE_LINES) expect(page, line).toContain(escHtml(line));
    const eks = await harness([], null);
    eks.deps.store.dashboard = withLines(declaredLinesOf([], undefined));
    const plain = (await everySection(eks, ALICE)).body;
    expect(plain).not.toContain(escHtml(ECS_NOT_THERE_HEADING));
    for (const line of ECS_NOT_THERE_LINES) expect(plain, line).not.toContain(escHtml(line));
  });
});

describe("the routes", () => {
  it("draws every Watching group on /settings from the board and the gate's steps", async () => {
    const h = await harness([], null);
    const page = await everySection(h, ALICE);
    expect(page.status).toBe(200);
    for (const g of WATCHING_GROUPS) expect(page.body, g.id).toContain(`id="${g.id}"`);
    expect(rowOf(page.body, "web")).toContain(escHtml(W.step_reason.cluster_unread));
    // core is fixed: What it checks offers no Remove for it. Its rows sit in a fold, so its Change form opens over the
    // page, still naming its key, with the row's own page one link away.
    const packsPop = /<div class="setting-change setting-pop" id="s-rules-packs-change" popover>[\s\S]*?<\/div>/.exec(
      page.body,
    )?.[0];
    expect(page.body).toContain('popovertarget="s-rules-packs-change"');
    expect(packsPop).toContain('name="key" value="rules.packs"');
    expect(packsPop).toContain('href="/settings/change/rules.packs"');
    const packs = (await h.get(ALICE, "/settings/change/rules.packs")).body;
    expect(packs).toContain(W.core_fixed);
    expect(packs).not.toContain('name="item" value="&quot;core&quot;"');
  });

  it("redirects /clusters to its Settings group", async () => {
    const h = await harness([], null);
    for (const p of ["/coverage", "/clusters"]) {
      const res = await h.get(VIEWER, p);
      expect([res.status, res.headers.location], p).toEqual([
        301,
        p === "/clusters" ? "/settings#w-clusters" : "/settings#watching",
      ]);
    }
    expect((await everySection(h, VIEWER)).body).toContain('id="w-clusters"><h3>Clusters</h3>');
  });

  it("runs the access-entry check once on an approver's ask, and lets no viewer run one", async () => {
    const calls: string[] = [];
    const h = await harness(calls, answer());
    const res = await h.post(ALICE, WATCHING_CHECK_ACTION, {}, WATCHING_CHECK_FORM);
    expect(res.status).toBe(200);
    expect(calls).toEqual(["eks_access_entries"]);
    expect(rowOf(res.body, "web")).toContain(escHtml(W.step_reason.mode_config_map));
    const viewer = await h.post(VIEWER, WATCHING_CHECK_ACTION, {}, WATCHING_CHECK_FORM);
    expect(viewer.status).not.toBe(200);
    expect(calls).toEqual(["eks_access_entries"]);
  });
});

// Watching › Advisory knowledge and Software lists from Inspector, with Check now.
describe("Watching › Advisory knowledge and Software lists from Inspector", () => {
  const status = {
    last_fetch_ms: NOW - 8 * 60_000,
    source: "wardensec_ai",
    delegation_until_ms: Date.UTC(2026, 11, 31),
  } as const;
  const panel = (over: Record<string, unknown> = {}) => ({
    status,
    checkable: true,
    intent: "adv",
    note: null,
    ...over,
  });

  it("shows the last fetch, its source and the delegation's end, and a Check now to an approver only", () => {
    const html = watchingParts(input({ advisories: panel() as never }))["w-knowledge"];
    expect(html).toContain("Last fetch");
    expect(html).toContain("8 minutes ago");
    expect(html).toContain("wardensec.ai");
    expect(html).toContain("31 Dec 2026");
    expect(html).toContain(`action="${ADVISORIES_CHECK_ACTION}"`);
    expect(html).toContain('name="intent" value="adv"');
    expect(
      watchingParts(input({ access: { kind: "read" }, advisories: panel({ intent: null }) as never }))["w-knowledge"],
    ).not.toContain("<form");
  });

  it("says when nothing was fetched yet, when the status could not be read, and when Check now is not wired", () => {
    const never = watchingParts(
      input({
        advisories: panel({
          status: { ...status, last_fetch_ms: null, source: null, delegation_until_ms: null },
        }) as never,
      }),
    )["w-knowledge"];
    expect(never).toContain("Not fetched yet");
    expect(never).toContain("Not recorded yet");
    expect(never).not.toMatch(/delegation/i);
    expect(never).toContain("The vendor&#39;s signing authority runs until");
    expect(watchingParts(input({ advisories: panel({ status: null }) as never }))["w-knowledge"]).toContain(
      "The fetch status read failed. The result is incomplete. Check the scanner log for the advisory request.",
    );
    expect(
      watchingParts(input({ advisories: panel({ checkable: false, intent: null }) as never }))["w-knowledge"],
    ).toContain("not available in this console");
    expect(watchingParts(input())["w-knowledge"]).toContain("Nothing about your accounts is sent.");
  });

  // One telling of what the fetch did, in the four states a person meets.
  it("says what the fetch did: refused since install, refused after a list, current, and the feed unreachable", () => {
    const T0 = NOW - 90 * 60_000;
    const tried = { failing_since_ms: T0, last_attempt_ms: NOW - 5 * 60_000, mode: "live" } as const;
    const refusal = { kind: "head", check: "delegation_span", since_ms: T0 } as const;
    const at = (s: Record<string, unknown>) =>
      watchingParts(input({ advisories: panel({ status: { ...status, ...s }, held: null }) as never }))["w-knowledge"];
    const never = at({ ...tried, last_fetch_ms: null, source: null, last_error: "rejected", rejected: refusal });
    expect(never).toContain("Warden has tried to fetch the advisory list every 15 minutes since");
    expect(never).toContain("each time, what the vendor&#39;s feed served was refused: the newest list failed a check");
    expect(never).toContain("Warden keeps trying.");
    expect(never).toContain("Until a list is accepted, your software is not matched against known flaws");
    expect(never).toContain("Never accepted; last tried");
    expect(never).not.toContain("Not fetched yet");
    const after = at({ ...tried, last_fetch_ms: T0 - 86_400_000, last_error: "rejected", rejected: refusal });
    expect(after).toContain("Warden last accepted an advisory list at");
    expect(after).toContain("has been refused");
    const current = at({ failing_since_ms: null, last_error: null });
    expect(current).toContain("and accepted it after its checks passed; it is current.");
    const stale = at({ failing_since_ms: null, last_error: null, head_expired_since_ms: NOW - 60 * 60_000 });
    expect(stale).toContain("Warden last accepted an advisory list at");
    expect(stale).toContain("out of date since");
    expect(current).not.toContain('class="warn"><p');
    const unreached = at({ ...tried, last_fetch_ms: null, source: null, last_error: "connect", rejected: null });
    expect(unreached).toContain("Warden has not been able to fetch the advisory list since");
    expect(unreached).toContain("the feed could not be reached");
    for (const html of [never, after, current, unreached]) expect(html).not.toMatch(/\b(head|seq|delegation)\b/i);
  });

  it("names a Check now just asked, and one that failed", () => {
    expect(watchingParts(input({ advisories: panel({ note: "asked" }) as never }))["w-knowledge"]).toContain(
      "was asked to run",
    );
    expect(watchingParts(input({ advisories: panel({ note: "failed" }) as never }))["w-knowledge"]).toContain(
      "could not be asked",
    );
  });

  it("describes the software lists and puts every new row in Watching, and the ids row in Alerts", () => {
    expect(watchingParts(input())["w-lists"]).toContain("one export a day");
    for (const k of [
      "intel.advisories.fetch",
      "intel.advisories.sbom_export",
      "vulns.ami_max_age_days",
      "vulns.image_max_age_days",
    ]) {
      expect(sectionOf(POLICY_KEY_TABLE[k] as never), k).toBe("watching");
    }
    expect(sectionOf(POLICY_KEY_TABLE["notify.vuln_ids"] as never)).toBe("alerts");
  });

  async function route(check: "yes" | "no" | "throws") {
    const h = await harness([], null);
    h.deps.advisoryStatus = () => Promise.resolve(status);
    if (check !== "no") {
      h.deps.checkAdvisories = check === "yes" ? () => Promise.resolve(true) : () => Promise.reject(new Error("down"));
    }
    return h;
  }

  it("asks the fetch function once on an approver's Check now, and lets no viewer ask", async () => {
    const h = await route("yes");
    let asked = 0;
    h.deps.checkAdvisories = () => {
      asked += 1;
      return Promise.resolve(true);
    };
    const res = await h.post(ALICE, ADVISORIES_CHECK_ACTION, {}, ADVISORIES_CHECK_FORM);
    expect([res.status, res.headers.location]).toEqual([303, "/settings?tab=watching&advisories=asked#w-knowledge"]);
    expect(asked).toBe(1);
    const viewer = await h.post(VIEWER, ADVISORIES_CHECK_ACTION, {}, ADVISORIES_CHECK_FORM);
    expect(viewer.status).not.toBe(303);
    expect(asked).toBe(1);
  });

  it("says so when the function could not be asked, never silence", async () => {
    for (const mode of ["throws", "no"] as const) {
      const h = await route(mode);
      const res = await h.post(ALICE, ADVISORIES_CHECK_ACTION, {}, ADVISORIES_CHECK_FORM);
      expect(res.headers.location).toBe("/settings?tab=watching&advisories=failed#w-knowledge");
    }
    const h = await route("yes");
    expect((await h.get(ALICE, "/settings?tab=watching&advisories=failed")).body).toContain(
      "could not be asked just now",
    );
    expect((await everySection(h, ALICE)).body).toContain("Last fetch");
  });
});

it("distinguishes all three observed authentication modes", () => {
  const items: CheckAnswer["items"] = [
    { subject: `${DASH_ACCT_A}/us-east-1/home`, status: "done", reason: "mode_api", detail: "API" },
    { subject: `${DASH_ACCT_B}/us-west-2/web`, status: "needed", reason: "mode_config_map", detail: "CONFIG_MAP" },
  ];
  const only = watchingParts(input({ check: answer({ items }) }))["w-clusters"];
  const both = watchingParts(
    input({
      check: answer({
        items: [
          {
            subject: `${DASH_ACCT_A}/us-east-1/home`,
            status: "done",
            reason: "mode_api",
            detail: "API_AND_CONFIG_MAP",
          },
        ],
      }),
    }),
  )["w-clusters"];
  expect(rowOf(only, "home")).toContain("<code>API</code>");
  expect(rowOf(both, "home")).toContain("<code>API_AND_CONFIG_MAP</code>");
  expect(rowOf(only, "web")).toContain("CONFIG_MAP does not allow access entries");
  expect(rowOf(only, "web")).not.toContain("No step needed");
});

describe("the install's place in AWS Organizations", () => {
  it("says the observed organization role of a single-account install, and an unread one as unread", () => {
    const at = (role: "management" | "member" | "none" | "unobserved") => {
      const b = board();
      const one = { ...b, coverage: { ...b.coverage, organization: { role, directory: "not_applicable" as const } } };
      return watchingParts(input({ board: one }))["w-accounts"];
    };
    expect(at("member")).toContain("AWS Organizations: This is a member account.");
    expect(at("none")).toContain("This account is standalone.");
    expect(at("unobserved")).toContain("organization role could not be read");
  });
});

describe("the watch scope's boundary", () => {
  it("names each identity and words all, only and except scopes truthfully from both account and region scope", () => {
    const at = (accounts: Json, regions: Json = { mode: "all", regions: [] }, degraded = false) =>
      watchingParts(
        input({ policy: { ...POLICY_DEFAULTS, "scope.accounts": accounts, "scope.regions": regions }, degraded }),
      )["w-accounts"];

    const allHtml = at({ mode: "all", accounts: [] });
    expect(allHtml).toContain(escHtml(W.scope_boundary("all", "all")));
    expect(allHtml).toContain("Wardensec-Validate reads only the account summary");
    expect(allHtml).toContain("Wardensec-Hub-ReadOnly");
    expect(allHtml).toContain("Wardensec-Spoke-ReadOnly");
    expect(allHtml).toContain("read every account and Region found");
    expect(allHtml).not.toContain("setup's validation probe");
    expect(allHtml).not.toContain("read only the listed accounts");

    const allAcctsOnlyRegions = at({ mode: "all", accounts: [] }, { mode: "only", regions: ["us-east-1"] });
    expect(allAcctsOnlyRegions).toContain(escHtml(W.scope_boundary("all", "only")));
    expect(allAcctsOnlyRegions).toContain("read every account found, in only the listed Regions");
    expect(allAcctsOnlyRegions).not.toContain("every Region");
    expect(allAcctsOnlyRegions).not.toContain("read every account and Region found");

    const allAcctsExceptRegions = at({ mode: "all", accounts: [] }, { mode: "except", regions: ["eu-west-1"] });
    expect(allAcctsExceptRegions).toContain(escHtml(W.scope_boundary("all", "except")));
    expect(allAcctsExceptRegions).toContain(
      "read every account found, in every Region found except the excluded Regions",
    );
    expect(allAcctsExceptRegions).not.toContain("read every account and Region found");

    const onlyHtml = at({ mode: "only", accounts: [DASH_ACCT_A, DASH_ACCT_B] });
    expect(onlyHtml).toContain(escHtml(W.scope_boundary("only", "all")));
    expect(onlyHtml).toContain("read only the listed accounts and the install account, in every Region found");

    const onlyBoth = at({ mode: "only", accounts: [DASH_ACCT_A] }, { mode: "only", regions: ["us-east-1"] });
    expect(onlyBoth).toContain(escHtml(W.scope_boundary("only", "only")));
    expect(onlyBoth).toContain("read only the listed accounts and the install account, in only the listed Regions");
    expect(onlyBoth).not.toContain("every Region");

    const exceptHtml = at({ mode: "except", accounts: [DASH_ACCT_B] });
    expect(exceptHtml).toContain(escHtml(W.scope_boundary("except", "all")));
    expect(exceptHtml).toContain("read every account found except the excluded accounts, in every Region found");
    expect(exceptHtml).not.toContain("read only the listed accounts");

    const degradedHtml = at({ mode: "only", accounts: [DASH_ACCT_A] }, { mode: "all", regions: [] }, true);
    expect(degradedHtml).toContain(escHtml(W.scope_boundary("unavailable", "unavailable")));
  });
});

it("cross-links detection budgets to Defend limits while keeping them separate", () => {
  const budgets = watchingParts(input())["w-budgets"];
  expect(budgets).toContain('href="#s-defend"');
  expect(budgets).toContain("Defend limits and exclusions are signed separately");
  expect(budgets).not.toContain('action="/authority/defend.settings/draft"');
});

it("keeps the #s-defend anchor on /settings in both normal and Defend create-failure states", async () => {
  const normal = await harness([], null);
  const okRes = await everySection(normal, ALICE);
  expect(okRes.status).toBe(200);
  // Defend's settings stand on their own section page.
  expect(okRes.body).toContain('href="/settings?tab=defend#s-defend"');
  expect(okRes.body).toContain('id="s-defend"');

  const failed = await harness([], null);
  failed.deps.defendDeployment = undefined;
  failed.deps.defendCreateFailure = () =>
    Promise.resolve({
      stack: "wardensec-defend",
      reason: "AWS refused the resource.",
    });
  const failRes = await everySection(failed, ALICE);
  expect(failRes.status).toBe(200);
  expect(failRes.body).toContain('href="/settings?tab=defend#s-defend"');
  expect(failRes.body).toContain('id="s-defend"');
  expect(failRes.body).toContain("AWS refused the resource.");
});
