import { expect, it } from "vitest";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { completenessHtml } from "../pages/overview.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { completenessOf } from "./completeness.js";

// Every page that counts a scan's reads (Overview, Runs, Settings › Watching, through one function, and Rules) says
// what one read is, the cluster included, and that planned skips are counted apart.
it("states the one basis of every read count, the cluster unit and planned skips included", () => {
  expect(SCAN_READ_WORDS.basis).toContain("one cluster");
  expect(SCAN_READ_WORDS.basis).toContain("counted apart");
  const board = DashboardInput.parse(dashboardInput());
  const html = completenessHtml(completenessOf(board, { accountReads: null, rules: null }));
  expect(html).toContain("data-read-basis");
});
