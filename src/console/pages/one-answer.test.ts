import { describe, expect, it } from "vitest";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import { AccountReads } from "../../model/account-reads.js";
import { DASH_ACCT_A, dashboardHistory, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { regionClusterScopeHash } from "../../run/scope-policy.js";
import { auditLogsOf, auditLogWords } from "../model/audit-log.js";
import { completenessOf, lastFullWords } from "../model/completeness.js";
import { boardReadSentence, scanReadCounts, scanReadOf, unreadSentence, unreadServices } from "../model/scan-read.js";
import { manifestStub } from "./__fixtures__/console.js";
import { renderRun, renderRuns } from "./runs.js";
import { type WatchingInput, watchingParts } from "./settings/watching.js";

// One stored state, every page that states it: the full scan's read and the cluster's audit log are each computed by
// one function, and the Runs list, the run's page and Settings > Watching say the same numbers and words.

const MEMORYDB_REGION = "us-west-1";

/** The first full scan of the live install: every read made, one service not offered in one region. */
function scan(): DashboardInput {
  const input = dashboardInput();
  input.coverage.cluster_rows = [
    {
      account: DASH_ACCT_A,
      region: "us-east-1",
      name: "demo-eks",
      observation: "resident",
      observed_from_aws: true,
      inside_read_at: "2026-10-22T06:00:00Z",
    },
  ];
  input.coverage.clusters = [1, 1];
  input.coverage.clusters_from_aws = [1, 1];
  const board = sweepDashboardInput(DashboardInput.parse(input));
  board.coverage.receipts.push({
    collector: "dataservices",
    account: DASH_ACCT_A,
    region: MEMORYDB_REGION,
    status: "OK",
    unresolved: ["memorydb"],
  });
  return board;
}

const partialReads = (): AccountReads =>
  AccountReads.parse({
    v: 2,
    generation: 1,
    total_accounts: 1,
    scope_hash: regionClusterScopeHash(undefined, undefined),
    rows: [
      {
        account: DASH_ACCT_A,
        planned: 396,
        completed: 395,
        global: true,
        regions: [MEMORYDB_REGION],
        result: "partial",
        last_full: null,
      },
    ],
  });

const watching = (board: DashboardInput, reads: AccountReads | null, over: Partial<WatchingInput> = {}) =>
  watchingParts({
    policy: { ...POLICY_DEFAULTS },
    board,
    accountReads: reads,
    hubAccount: DASH_ACCT_A,
    ownCluster: null,
    trail: null,
    pause: null,
    steps: null,
    check: null,
    checkable: false,
    access: { kind: "read" },
    checkIntent: null,
    now_ms: Date.parse("2026-10-22T09:00:00Z"),
    ...over,
  });

describe("what the scan read: one sentence on every page", () => {
  it("names the service and the Region once, and counts the scopes in the same words, on Runs, the run and Watching", () => {
    const board = scan();
    const reads = partialReads();
    const sentence = boardReadSentence(board, reads);
    // The reads were all made; the one service AWS does not offer there is named with its Region, and the scopes say 395 of 396.
    expect(sentence).toContain("MemoryDB was not read in 1 region (us-west-1): AWS does not offer it there");
    expect(sentence).toContain("395 of 396 planned scopes completed");
    expect(sentence).not.toContain("Last fully read");

    const history = dashboardHistory();
    const runs = renderRuns({
      history,
      historyReadable: true,
      listing: null,
      posts: new Map(),
      page: 1,
      board: { ...board, run: { ...board.run, run_id: history.runs.at(-1)?.run_id ?? board.run.run_id } },
      accountReads: reads,
    }).body;
    // Runs and Watching say the scan's read as the completeness answer, which starts with the same sentence.
    const complete = completenessOf(board, { accountReads: reads });
    expect(complete.sentence.startsWith(sentence.replace(/\.$/, ""))).toBe(true);
    expect(runs).toContain(escHtml(complete.sentence));

    const run = renderRun({
      runId: board.run.run_id,
      summary: history.runs.at(-1) ?? null,
      manifest: manifestStub(),
      post: null,
      input: board,
      accountReads: reads,
    }).body;
    expect(run).toContain(escHtml(sentence));

    const accounts = watching(board, reads)["w-accounts"];
    expect(accounts).toContain(escHtml(complete.sentence));
    // The account row does not say "unknown": it says when the accounts were last read in full, as every page says it,
    // and when the newest scan ran; the summary above it names the service AWS does not offer.
    const at = accounts.indexOf(`data-account="${DASH_ACCT_A}"`);
    expect(at).toBeGreaterThan(-1);
    const row = accounts.slice(at, accounts.indexOf("</tr>", at));
    expect(row).not.toContain("Last fully read: unknown");
    expect(row).toContain(escHtml(lastFullWords(complete)));
    expect(accounts).toContain("The newest scan ran");
  });

  it("is computed by one function: the counts and the unread services come from the board's receipts and the account reads", () => {
    const board = scan();
    const read = scanReadOf(board, partialReads());
    expect(read.unread).toEqual(unreadServices(board));
    expect(read.scopes).toEqual({ planned: 396, completed: 395 });
    expect(scanReadCounts(read)).toContain(unreadSentence(read.unread));
    // With no account reads stored the sentence still names the service, and claims no scope count.
    const alone = scanReadCounts(scanReadOf(board, null));
    expect(alone).toContain("MemoryDB was not read in 1 region (us-west-1)");
    expect(alone).not.toContain("planned scopes");
  });

  it("opens the fold of what could not be read when it holds a gap, and names the service there too", () => {
    const board = scan();
    const html = watching(board, partialReads())["w-unread"];
    expect(html).toMatch(/^<details class="fold" open>/);
    expect(html).toContain("Services not read");
    expect(html).toContain("MemoryDB was not read in 1 region (us-west-1)");
  });
});

describe("the cluster's audit log: logs read and the logging setting are said apart, the same way on every page", () => {
  const cluster = (board: DashboardInput) => board.coverage.cluster_rows?.[0];

  it("says the records were read and the setting was not, in those words, and quotes Install's own label for it", () => {
    const board = scan();
    board.coverage.receipts.push({
      collector: "eks-audit",
      account: DASH_ACCT_A,
      region: "us-east-1",
      status: "OK",
      cluster: cluster(board)?.name,
    });
    const html = watching(board, null, { auditSetting: "unread" })["w-clusters"];
    expect(html).toContain(escHtml("The audit log's records were read."));
    expect(html).toContain(escHtml("The cluster's logging setting was not read"));
    expect(html).toContain("Cluster audit log: not read");
  });

  it("reports a partially read audit log even when its other receipt and the logging setting are good", () => {
    const board = scan();
    const receipt = {
      collector: "eks-audit",
      account: DASH_ACCT_A,
      region: "us-east-1",
      cluster: cluster(board)?.name,
    };
    board.coverage.receipts.push({ ...receipt, status: "OK" }, { ...receipt, status: "PARTIAL", reason: "ReadFailed" });
    const html = watching(board, null, { auditSetting: "on" })["w-clusters"];
    expect(html).toContain(escHtml("The audit log's records were read only in part."));
    expect(html).toContain("Audit logging is switched on in the cluster.");
    expect(html).not.toContain(escHtml("The audit log's records were read."));
  });

  it("says nothing of the setting when the install's setup panel was not read, and never says logs were read without a receipt", () => {
    const board = scan();
    const html = watching(board, null)["w-clusters"];
    expect(html).not.toContain("logging setting");
    expect(html).toContain(escHtml("No read of the audit log's records is on record for this cluster."));
    expect(auditLogWords("read", "on")).toBe(
      "The audit log's records were read. Audit logging is switched on in the cluster.",
    );
    expect(auditLogsOf({ aws: { ok: false, words: "", receipts: [] } })).toBe("none");
  });
});
