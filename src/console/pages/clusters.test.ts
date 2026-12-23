import { describe, expect, it } from "vitest";
import type { ClusterRef, Coverage } from "../../model/manifest.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { seededRng } from "../../normalise/__fixtures__/ctx.js";
import { HandleTable } from "../../normalise/handles.js";
import { RUN_ID, receipt, SHA_A, SHA_B } from "../../render/__fixtures__/digest.js";
import { escHtml, sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { buildRunReply, type Ctx } from "../../render/layouts.js";
import { DigestInput } from "../../render/types.js";
import {
  buildDashboardInput,
  buildDigestInput,
  type DashboardArgs,
  type DigestArgs,
  dashboardLinks,
} from "../../run/digest.js";
import { WATCHING_WORDS } from "../words/settings.js";
import { clustersPart, whenUtc } from "./clusters.js";

// Settings › Watching › Clusters (multi-cluster, U5;: the /clusters page's subject moved here and the page
// redirects, so these tests read the part Settings draws). Three properties this file exists to hold:
//   - one row per cluster discovery returned, never blank, never green by default, never absent;
//   - the two ratios here are the digest's own — proven against the Slack field the same coverage renders;
//   - every command the screen prints is a READ (the estate's replace-never-add allowlist trap generalises: a
//     product that prints a mutating command is a product that gets pasted into production).

const ACCT_A = "123456789012";
const ACCT_B = "234567890123";
const HOME = "ops-main";

function clusterRef(name: string, over: Partial<ClusterRef> = {}): ClusterRef {
  return {
    account: ACCT_A,
    region: "eu-central-1",
    name,
    resident: false,
    observation: "aws",
    observed_from_aws: true,
    inside_reason: "NoInClusterReader",
    ...over,
  };
}

const READ_AT = "2026-09-12T06:00:00.000Z";

function estate(): ClusterRef[] {
  return [
    clusterRef(HOME, {
      region: "eu-west-1",
      resident: true,
      observation: "resident",
      inside_read_at: READ_AT,
      inside_reason: undefined,
    }),
    clusterRef("web"),
    clusterRef("reports", { account: ACCT_B }),
    clusterRef("batch", { observation: "excluded", inside_reason: "ByPolicy" }),
  ];
}

function coverageOf(clusters: readonly ClusterRef[], extra: readonly CollectorReceipt[] = []): Coverage {
  const receipts: CollectorReceipt[] = [
    ...[...new Set(clusters.map((c) => `${c.account}/${c.region}`))].map((scope) => {
      const [account = ACCT_A, region = "eu-central-1"] = scope.split("/");
      return receipt({ collector: "eks", account, region });
    }),
    ...clusters.map((c) =>
      c.inside_read_at !== undefined
        ? receipt({ collector: "k8s", account: c.account, cluster: c.name, region: undefined })
        : receipt({
            collector: "k8s",
            account: c.account,
            cluster: c.name,
            region: undefined,
            status: "SKIPPED",
            reason: c.inside_reason ?? "NoInClusterReader",
          }),
    ),
    ...clusters.map((c) =>
      receipt({
        collector: "eks-audit",
        account: c.account,
        cluster: c.name,
        region: undefined,
        ...(c.observation === "excluded" ? { status: "SKIPPED" as const, reason: "ByPolicy" as const } : {}),
      }),
    ),
    ...extra,
  ];
  return {
    accounts: [ACCT_A, ACCT_B],
    regions_by_account: { [ACCT_A]: ["eu-west-1", "eu-central-1"], [ACCT_B]: ["eu-central-1"] },
    clusters: [...clusters],
    receipts,
    controls: { pass: 4, fail: 0, na: 0 },
    org_mode: "delegated",
    planned_collectors: ["eks", "k8s", "eks-audit"],
    cluster_reads: Object.fromEntries(
      clusters.map((c) => [
        `${c.account}/${c.region}/${c.name}`,
        c.inside_read_at === undefined ? { via: "none" as const } : { via: "in_process" as const, items: 42 },
      ]),
    ),
  };
}

function digestArgsOf(coverage: Coverage): DigestArgs {
  return {
    now: "2026-09-12T06:20:00.000Z",
    run: { run_id: RUN_ID, started: "2026-09-12T06:00:00.000Z", state: "COMPLETE", instance_id: "wardensec" },
    baseline: { run_id: null, repost: false, unconfirmed: false, bootstrap: false, repostFingerprints: new Set() },
    coverage,
    chain: { prev: SHA_A, cur: SHA_B },
    findings: [],
    lifecycle: null,
    suppressions: [],
    policyDelta: null,
    model: null,
    evidence: [],
    events: [],
    warmDays: 30,
    handles: new HandleTable({ rng: seededRng(4) }),
    accounts: [{ id: ACCT_A, alias: "hub" }, { id: ACCT_B }],
    failedAccounts: [],
    settings: {
      max_items: 5,
      min_severity: "high",
      critical_reminder_days: 7,
      high_reminder_days: 30,
      board_weekday: "mon",
    },
    footer: {
      image_digest: `sha256:${"b".repeat(64)}`,
      rulepack_version: "v0.1.0",
      policy_git_sha: "c0ffee1",
      policy_hash: SHA_A,
      region: "us-west-1",
      state_bucket: `wardensec-state-${ACCT_A}-abcdefgh`,
    },
    canaries: [],
    detector_packs: ["core"],
    packs: ["core"],
  };
}

function boardOf(coverage: Coverage): DashboardInput {
  const args = digestArgsOf(coverage);
  const digest = buildDigestInput(args);
  const dashboard: DashboardArgs = {
    digest,
    findings: [],
    coverage,
    handles: args.handles,
    verdicts: null,
    suppressions: [],
    accounts: [...args.accounts],
    finished: "2026-09-12T06:04:00.000Z",
    links: dashboardLinks({
      region: "us-west-1",
      state_bucket: `wardensec-state-${ACCT_A}-abcdefgh`,
      instance_id: "wardensec",
      run_id: RUN_ID,
      analyst_role_name: "wardensec-analyst",
    }),
    history: null,
  };
  return sweepDashboardInput(DashboardInput.parse(buildDashboardInput(dashboard)));
}

// The digest's own Slack field for the same coverage: `*Clusters*\n4 of 4 watched from AWS · Warden runs inside
// 1 of 4`. Nothing here re-derives the numbers; it reads what the reply says.
function digestClusterLine(coverage: Coverage): string {
  const parsed = DigestInput.parse(buildDigestInput(digestArgsOf(coverage)));
  const ctx: Ctx = {
    table: parsed.handles,
    accounts: parsed.accounts,
    packs: parsed.packs,
    detector_packs: parsed.detector_packs,
  };
  const field = buildRunReply(parsed, ctx, 0, 0).fields.find((f) => f.startsWith("*Clusters*"));
  if (field === undefined) throw new Error("the run reply carries no Clusters field");
  return field.slice("*Clusters*\n".length);
}

describe("Settings › Watching › Clusters", () => {
  it("names every cluster in the estate, with the mode, the AWS-side read, whether Warden runs inside it and a next step", () => {
    const body = clustersPart(boardOf(coverageOf(estate())));
    for (const name of [HOME, "web", "reports", "batch"]) {
      expect(body, name).toContain(`<td>${untrustedHtml(name)}</td>`);
    }
    // The three Warden does not run inside say so in words, and say what it costs.
    expect(body).toContain(escHtml("none — Warden does not run inside this cluster; it is watched from AWS"));
    expect(body).toContain(escHtml("none — excluded by the register"));
    // what a cluster watched from AWS costs is said once for the table; the next step is the read command behind the
    // one Details (its prose named builder words a Settings page may not carry).
    expect(body).toContain(escHtml(WATCHING_WORDS.from_aws));
    expect(body).toContain("aws eks describe-cluster --name web --region eu-central-1 --query cluster.logging");
    expect(body).toMatch(
      /Runs on the setup machine with the reader identity for account \d{12}, Region eu-central-1\.[\s\S]*?<code class="mono">warden cluster preflight web --account \d{12} --region eu-central-1<\/code> <button type="button" data-copy/,
    );
    expect(clustersPart(boardOf(coverageOf(estate())), { hosting: "ecs" })).not.toContain("warden cluster preflight");
    expect(body).toContain("<th>In-cluster checks</th>");
    expect(body).not.toContain("from inside");
    expect(body).not.toContain("cloud side");
    // The home cluster carries the time it was read, not a tick.
    // In the words the rest of Settings uses, never a bare "Z".
    expect(body).toContain("ran 12 Sep 2026, 06:00 UTC");
    expect(body).not.toMatch(/\d{2}:\d{2}Z/);
    // A time that is not written in UTC is printed as it came, never sliced and called Z.
    expect(whenUtc("2026-09-12T08:00:00+02:00")).toBe("2026-09-12T08:00:00+02:00");
    // The control-plane streams are read per cluster; the row names the receipt beside the eks read.
    expect(body).toContain(escHtml("read — EKS complete, EKS audit log complete"));
    expect(body).not.toContain("eks-audit collector is not in this build");
    expect(body).toContain(
      escHtml("Warden runs inside 1 of the 4 clusters in your accounts. The other 3 are watched from AWS only"),
    );
  });

  // Two clusters called "prod" in two accounts is legitimate and common — the register and the CLI both treat it as an
  // ambiguity to resolve rather than a name to guess at. Counting a card's open findings by name alone showed each card
  // the other's findings and said "N open findings name this cluster" about a cluster they do not name. the per-cluster
  // cards became one table row each; the count is the row's Open findings cell.
  it("counts a row's open findings by account and name, not by name alone", () => {
    const twins = [
      clusterRef("prod", { account: ACCT_A }),
      clusterRef("prod", { account: ACCT_B, region: "us-west-2" }),
    ];
    const board = boardOf(coverageOf(twins));
    const finding = (account: string, fid: string) => ({
      fid,
      rule_id: "V-001",
      title: "An inline credential in a ConfigMap",
      severity: "high" as const,
      state: "NEW" as const,
      age_days: 1,
      first_seen: "2026-09-11T06:00:00.000Z",
      last_seen: "2026-09-12T06:00:00.000Z",
      account: { id: account },
      region: "us-west-2",
      cluster: "prod",
      resources: [],
      observed: `a credential in ${account}`,
      evidence: [],
    });
    const withFindings = {
      ...board,
      findings: [finding(ACCT_A, "f/aaaaaaaaaaaa"), finding(ACCT_B, "f/bbbbbbbbbbbb")],
    };
    const body = clustersPart(DashboardInput.parse(withFindings));
    const rows = body
      .split('<tr data-cluster="prod">')
      .slice(1)
      .map((r) => r.slice(0, r.indexOf("</tr>")));
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row).toMatch(/<td>1<\/td>$/);
  });

  it("prints the two ratios the digest printed, for every shape of estate", () => {
    const all = estate().map((c) => ({ ...c, inside_read_at: READ_AT, inside_reason: undefined }));
    const none = estate().map((c) => ({
      ...c,
      inside_read_at: undefined,
      inside_reason: "NoInClusterReader" as const,
    }));
    const awsBlind = estate().map((c) => ({ ...c, observed_from_aws: false }));
    for (const clusters of [estate(), all, none, awsBlind, [] as ClusterRef[]]) {
      const coverage = coverageOf(clusters);
      const line = digestClusterLine(coverage);
      expect(line).toMatch(/^[0-9]+ of [0-9]+ watched from AWS · Warden runs inside [0-9]+ of [0-9]+$/);
      expect(clustersPart(boardOf(coverage)), line).toContain(escHtml(line));
    }
  });

  it("says how many clusters are unread, and says nothing of the sort when none is", () => {
    const all = estate().map((c) => ({ ...c, inside_read_at: READ_AT, inside_reason: undefined }));
    const read = clustersPart(boardOf(coverageOf(all)));
    expect(read).not.toContain("watched from AWS only");
    expect(read).toContain("Warden runs inside 4 of 4");
    const one = clustersPart(boardOf(coverageOf([...all.slice(0, 3), clusterRef("batch")])));
    expect(one).toContain(
      escHtml("Warden runs inside 3 of the 4 clusters in your accounts. The other 1 is watched from AWS only"),
    );
  });

  it("never prints a command that changes anything", () => {
    const body = clustersPart(boardOf(coverageOf(estate().map((c) => ({ ...c, observed_from_aws: false })))));
    const commands = [...body.matchAll(/<(?:pre|code)[^>]*>([^<]*)<\/(?:pre|code)>/g)].map((m) => m[1] ?? "");
    expect(commands.some((c) => c.startsWith("aws "))).toBe(true);
    for (const c of commands) {
      expect(c, c).not.toMatch(/\b(update|put|create|delete|attach|detach|modify|associate)-/);
    }
  });

  // `cluster_rows[].inside_reason` is `z.string().max(48)` on the board, not the manifest's `ReceiptReason` enum, so
  // a board written by another build — or an object placed in the bucket — can carry any word inside 48 characters.
  // The words table is an object literal: `toString` resolved to an inherited function, the unknown-token fallback
  // was skipped, and the screen threw on `escHtml(undefined)`. One row's word took down the whole page.
  it("renders a row whose reason is an inherited Object.prototype name", () => {
    const base = boardOf(coverageOf(estate()));
    for (const reason of ["toString", "constructor", "valueOf", "hasOwnProperty"]) {
      const raw = JSON.parse(JSON.stringify(base)) as {
        coverage: { cluster_rows: { name: string; inside_reason?: string }[] };
      };
      const row = raw.coverage.cluster_rows.find((r) => r.name === "web");
      expect(row, reason).toBeDefined();
      (row as { inside_reason?: string }).inside_reason = reason;
      const body = clustersPart(DashboardInput.parse(raw));
      expect(body, reason).toContain("no plain-words entry");
      expect(body, reason).toContain(escHtml(reason));
      expect(body, reason).not.toContain("undefined");
    }
  });

  it("says a board with no cluster rows has none, rather than rendering an empty table", () => {
    const board = boardOf(coverageOf(estate()));
    const { cluster_rows: _rows, ...coverage } = board.coverage;
    const older = DashboardInput.parse({ ...board, coverage });
    const body = clustersPart(older);
    expect(body).toContain(escHtml(WATCHING_WORDS.no_rows));
    expect(body).not.toContain("<tbody></tbody>");
  });

  it("says a board that disagrees with itself disagrees with itself", () => {
    const board = boardOf(coverageOf(estate()));
    const lying = DashboardInput.parse({
      ...board,
      coverage: { ...board.coverage, clusters: [4, 4] as [number, number] },
    });
    expect(clustersPart(lying)).toContain("This board disagrees with itself");
  });

  it("before the first board, says nothing has looked yet", () => {
    const body = clustersPart(null);
    expect(body).toContain(escHtml(WATCHING_WORDS.no_board));
    expect(body).not.toContain("warden cluster preflight");
  });

  it("escapes an estate's names", () => {
    const board = boardOf(coverageOf(estate()));
    const hostile = '<img src=x onerror="alert(1)">';
    const rows = (board.coverage.cluster_rows ?? []).map((r, i) => (i === 0 ? { ...r, name: hostile } : r));
    const input = DashboardInput.parse({ ...board, coverage: { ...board.coverage, cluster_rows: rows } });
    const body = clustersPart(input);
    expect(body).not.toContain("<img");
    expect(body).toContain(escHtml(hostile));
    expect(body).not.toMatch(/\sstyle="/);
  });

  it("blames an access entry only when the in-cluster read was denied, and names each other reason truthfully", () => {
    const attempted = "2026-09-12T06:05:00Z";
    const rows = [
      clusterRef("denied", { inside_attempted_at: attempted, inside_reason: "AccessDenied" }),
      // Working access entry (no gate step needed), but the cluster endpoint blocks egress.
      clusterRef("egress-blocked", { inside_attempted_at: attempted, inside_reason: "EksEndpointUnreachable" }),
      clusterRef("not-enrolled", { inside_reason: "NoInClusterReader" }),
      clusterRef("profile-skip", { inside_reason: "ByProfile" }),
      clusterRef("excluded", { observation: "excluded", inside_reason: "ByPolicy" }),
      clusterRef("timed-out", { inside_attempted_at: attempted, inside_reason: "Timeout" }),
      clusterRef("reason-missing", { inside_attempted_at: attempted, inside_reason: undefined }),
      clusterRef("other-acct", { account: ACCT_B, inside_reason: "NoInClusterReader" }),
      clusterRef("other-acct-zero", { account: ACCT_B, inside_reason: "ByPolicy" }),
    ];
    const base = boardOf(coverageOf(rows));
    const board = DashboardInput.parse({
      ...base,
      coverage: {
        ...base.coverage,
        cluster_rows: rows.map((r) => ({
          account: r.account,
          region: r.region,
          name: r.name,
          observation: r.observation,
          observed_from_aws: r.observed_from_aws,
          ...(r.inside_attempted_at === undefined ? {} : { inside_attempted_at: r.inside_attempted_at }),
          ...(r.inside_reason === undefined ? {} : { inside_reason: r.inside_reason }),
        })),
      },
    });
    const body = clustersPart(board, {
      hosting: "ecs",
      hubAccount: ACCT_A,
      steps: { at_ms: Date.UTC(2026, 8, 12, 7, 0, 0), steps: [] },
    });
    const rowOf = (name: string) => {
      const at = body.indexOf(`data-cluster="${name}"`);
      return at < 0 ? "" : body.slice(at, body.indexOf("</tr>", at));
    };
    expect(body).toContain(
      "Defend can protect AWS resources on ECS and EKS. Kubernetes admission, enforcement and runtime sensors require embedded hosting.",
    );
    const M = WATCHING_WORDS.mode_unreported_by_cause;
    expect(rowOf("denied")).toContain(escHtml(M.access_denied));
    expect(rowOf("egress-blocked")).toContain(escHtml(M.endpoint_unreachable));
    expect(rowOf("egress-blocked")).not.toContain("until an access entry lets Warden in");
    expect(rowOf("not-enrolled")).toContain(escHtml(M.not_enrolled));
    expect(rowOf("not-enrolled")).not.toContain("until an access entry lets Warden in");
    expect(rowOf("profile-skip")).toContain(escHtml(M.skipped_by_profile));
    expect(rowOf("profile-skip")).not.toContain("until an access entry lets Warden in");
    expect(rowOf("excluded")).toContain(escHtml(M.excluded));
    expect(M.excluded).toContain("remove the exclusion to watch this cluster");
    expect(M.excluded).not.toMatch(/read inside/);
    expect(rowOf("excluded")).not.toContain("until an access entry lets Warden in");
    expect(rowOf("reason-missing")).toContain(escHtml(WATCHING_WORDS.mode_unreported_no_reason));
    for (const words of Object.values(M)) expect(rowOf("reason-missing")).not.toContain(escHtml(words));
    expect(rowOf("timed-out")).toContain(escHtml(M.read_incomplete));
    expect(rowOf("timed-out")).not.toContain("until an access entry lets Warden in");
    for (const cross of ["other-acct", "other-acct-zero"]) {
      expect(rowOf(cross)).toContain(escHtml(M.aws_only_other_account));
      expect(rowOf(cross)).toContain(escHtml("AWS-side only · another watched account"));
      expect(rowOf(cross)).not.toMatch(/select it when setting up Watch/i);
      expect(rowOf(cross)).not.toContain("Not enrolled");
      expect(rowOf(cross)).not.toContain("until an access entry lets Warden in");
    }
  });

  it("names wardensec-reader on embedded resident AccessDenied and AWS-only on non-resident clusters, never access entries or Watch enrollment", () => {
    const rows = [
      clusterRef(HOME, {
        region: "eu-west-1",
        resident: true,
        observation: "resident",
        inside_reason: "AccessDenied",
      }),
      clusterRef("sibling"),
      clusterRef("other-acct", { account: ACCT_B }),
    ];
    const base = boardOf(coverageOf(rows));
    const board = DashboardInput.parse({
      ...base,
      coverage: {
        ...base.coverage,
        cluster_rows: rows.map((r) => ({
          account: r.account,
          region: r.region,
          name: r.name,
          observation: r.observation,
          observed_from_aws: r.observed_from_aws,
          ...(r.inside_reason === undefined ? {} : { inside_reason: r.inside_reason }),
        })),
      },
    });
    const body = clustersPart(board, {
      ownCluster: `arn:aws:eks:eu-west-1:${ACCT_A}:cluster/${HOME}`,
      hubAccount: ACCT_A,
      steps: { at_ms: Date.UTC(2026, 8, 12, 7, 0, 0), steps: [] },
    });
    const rowOf = (name: string) => {
      const at = body.indexOf(`data-cluster="${name}"`);
      return at < 0 ? "" : body.slice(at, body.indexOf("</tr>", at));
    };
    const M = WATCHING_WORDS.mode_unreported_by_cause;
    expect(rowOf(HOME)).toContain(escHtml(M.resident_access_denied));
    expect(rowOf(HOME)).toContain("wardensec-reader");
    expect(rowOf(HOME)).not.toContain("access entry");
    for (const nonResident of ["sibling", "other-acct"]) {
      expect(rowOf(nonResident)).toContain(escHtml(M.aws_only_non_resident));
      expect(rowOf(nonResident)).not.toMatch(/select it when setting up Watch/i);
      expect(rowOf(nonResident)).not.toContain("access entry");
    }
  });

  it("never prints watched from AWS only when 0 of N clusters were watched from AWS and lists unread scopes", () => {
    const awsBlind = estate().map((c) => ({ ...c, observed_from_aws: false, inside_read_at: undefined }));
    const base = boardOf(coverageOf(awsBlind));
    const board = DashboardInput.parse({
      ...base,
      coverage: {
        ...base.coverage,
        receipts: [
          ...base.coverage.receipts,
          {
            collector: "eks",
            account: ACCT_A,
            region: "eu-west-1",
            cluster: HOME,
            status: "FAILED",
            reason: "AccessDenied",
          },
        ],
      },
    });
    const body = clustersPart(board);
    expect(body).toContain("0 of 4 clusters watched (not yet read from AWS)");
    expect(body).not.toContain("watched from AWS only");
    expect(body).toContain("data-unread-cluster-scopes");
    expect(body).toContain("AccessDenied");
  });
});
