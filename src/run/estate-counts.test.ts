import { describe, expect, it } from "vitest";
import { renderRun as renderCliRun } from "../cli/show.js";
import { firstScanBoard } from "../console/__fixtures__/first-scan.js";
import { estateBoard } from "../console/model/own-health.js";
import { scanCountsOf } from "../console/model/scan-counts.js";
import { renderFindings } from "../console/pages/findings.js";
import { boardGroups } from "../console/pages/now.js";
import { renderOverview } from "../console/pages/overview.js";
import { finding } from "../model/__fixtures__/samples.js";
import type { Finding } from "../model/finding.js";
import { CHART_GATE_TITLE } from "../model/own-finding.js";
import { RunId } from "../model/primitives.js";
import { DeliveryRound, freshBook } from "../notify/delivery.js";
import { runSummaryLine } from "../notify/push.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { dailyInput } from "../render/__fixtures__/digest.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { deltaLine } from "../render/layouts.js";
import { boardFor } from "../state/__fixtures__/fakes.js";
import { letterDraft } from "../witness/courier/letter.js";
import { runMailDraft } from "../witness/courier/run.js";
import { estateCounts, estateLedgerCounts, ledgerCounts } from "./digest.js";
import { runWebhookBody } from "./push.js";

// The run summary records the estate's counts beside the ledger's: Warden's checks on itself (rule V-025) are Install's,
// never the estate's, so every page and the Trend can state one number (LIVE-DIAGNOSIS fault 2: 11 high, never 13).

const row = (rule: string, sev: Finding["severity"]["assigned"], state: Finding["state"] = "BASELINE"): Finding => ({
  ...finding(),
  rule_id: rule,
  state,
  severity: { floor: "info", ceiling: "critical", assigned: sev, reasons: [] },
});

describe("a run's estate counts", () => {
  it("leave Warden's own rows out, and count a first scan's rows as new", () => {
    const rows = [
      row("V-002", "critical"),
      row("V-022", "high"),
      row("V-025", "high"),
      row("V-025", "high"),
      { ...row("V-012", "info"), title: CHART_GATE_TITLE },
      row("V-051", "medium", "RESOLVED"),
    ];
    const ledger = ledgerCounts(rows, null);
    expect(ledger.open_high).toBe(3);
    expect(estateCounts(rows)).toEqual({
      new: 2,
      changed: 0,
      reopened: 0,
      unobserved: 0,
      suppressed: 0,
      resolved: 1,
      open_critical: 1,
      open_high: 1,
      open: 2,
    });
  });
  it.each([false, true])(
    "counts the same estate findings in every delivery and the console (organization trail %s)",
    (orgTrail) => {
      const scan = firstScanBoard(dashboardInput(), "a".repeat(64), { orgTrail });
      const board = DashboardInput.parse(JSON.parse(JSON.stringify(scan.input)));
      const consoleCounts = scanCountsOf(board);
      expect(consoleCounts.openBy.critical).toBe(orgTrail ? 19 : 20);
      expect(consoleCounts.openBy.high).toBe(orgTrail ? 22 : 23);
      const counts = estateLedgerCounts(scan.bundle);
      const digest = {
        ...dailyInput(),
        counts: ledgerCounts(scan.bundle, null),
        estate_counts: estateCounts(scan.bundle),
      };
      const {
        found,
        changed,
        fixed,
        openBy: { critical, high },
      } = consoleCounts;
      expect(counts).toMatchObject({ new: found, changed, resolved: fixed, open_critical: critical, open_high: high });
      const delta = deltaLine(digest, false);
      for (const text of [
        `NEW ${found}`,
        `CHANGED ${changed}`,
        `RESOLVED ${fixed}`,
        `open CRIT ${critical}`,
        `open HIGH ${high}`,
      ])
        expect(delta).toContain(text);
      const summary = `${found} new, ${changed} changed, ${fixed} resolved; ${critical} open critical and ${high} open high.`;
      expect(runSummaryLine(counts)).toBe(summary);
      expect(
        runWebhookBody(
          {
            run_id: board.run.run_id,
            profile: "full",
            state: "COMPLETE",
            finished: board.run.finished,
            counts,
            chain_hash: "a".repeat(64),
            license: "valid",
            open_alarms: 0,
            spki: Buffer.from("fixture"),
          },
          "target",
          "delivery",
        ),
      ).toMatchObject({ text: `Warden run COMPLETE: ${summary}`, wardensec: { counts } });
      const findings = renderFindings(estateBoard(board), new URLSearchParams()).body;
      expect(findings).toContain(`${consoleCounts.open} open · ${critical} critical · 0 new`);
      expect(findings).toContain(`data-full-scan>${consoleCounts.rows} findings · full scan of`);
      expect(boardGroups(estateBoard(board), "")).toContain(`<b>${consoleCounts.open}</b> open from the full scan`);
      const at = new Date(board.run.finished);
      expect(renderOverview({ board, manifest: null, now: at }).body).toContain(
        `${consoleCounts.open} findings are open: ${critical} critical and ${high} high.`,
      );
      const runId = RunId.parse(board.run.run_id);
      expect(
        renderCliRun({
          run_id: runId,
          latest: true,
          manifest: null,
          post: null,
          board: boardFor(runId, [...scan.bundle]),
        }),
      ).toContain(
        `board: ${consoleCounts.open} open of ${consoleCounts.rows} estate findings (${critical} critical, ${high} high)`,
      );
      const now = Date.parse(board.run.finished);
      const book = new DeliveryRound(freshBook(now - 25 * 3_600_000, null), now);
      book.tallyRun({ profile: "full", state: "COMPLETE", counts, landed: [] });
      expect(letterDraft(book.letterInput([])).lines.join(" ")).toContain(
        `${found} new, ${changed} changed, ${fixed} fixed. Open: ${critical} critical, ${high} high.`,
      );
      const mail = runMailDraft({
        profile: "full",
        state: "COMPLETE",
        finished: board.run.finished,
        counts,
        reasons: ["severe"],
        alarms: [],
        license: [],
      }).lines.join(" ");
      expect(mail).toContain(
        `${found} new, ${changed} changed, ${fixed} fixed. Open: ${critical} critical, ${high} high.`,
      );
    },
  );
});
