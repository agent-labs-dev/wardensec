import { expect, it } from "vitest";
import { ACCOUNT, receipt } from "../model/__fixtures__/samples.js";
import { type CollectorReceipt, ENDPOINT_REFUSED } from "../model/receipt.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { projectAccountReads } from "./account-reads.js";
import type { ScopePlan } from "./scope.js";

const board = DashboardInput.parse(dashboardInput());
const region = "us-west-2";
const plan: Pick<ScopePlan, "accounts" | "cells" | "issues" | "known_places" | "clusters"> = {
  accounts: [{ account: ACCOUNT, session: "hub", status: "OK", in_org: false, regions: [region], provisional: false }],
  cells: [
    { collector: "iam", account: ACCOUNT, session: "hub", region: "global" },
    { collector: "ec2", account: ACCOUNT, session: "hub", region },
  ],
  issues: [],
  known_places: { regions: [], clusters: [] },
  clusters: [],
};
const regional = { ...receipt(), collector: "ec2", region } satisfies CollectorReceipt;
const all = [receipt(), regional];
const scan = { ...board.run, state: "COMPLETE" };
const next = {
  ...scan,
  started: "2026-11-12T06:00:00Z",
  finished: "2026-11-12T06:10:00Z",
  state: "PARTIAL",
};

it("carries the exact last successful scan interval through a partial scan of the same account and generation", () => {
  const before = projectAccountReads(plan, all, scan, 1, new Map());
  expect(before.rows[0]).toMatchObject({
    planned: 2,
    completed: 2,
    global: true,
    regions: [region],
    result: "complete",
    last_full: { started: scan.started, finished: scan.finished },
  });
  const lastFull = before.rows[0]?.last_full;
  if (lastFull == null) throw new Error("missing completed interval");
  const previous = new Map([[ACCOUNT, lastFull]]);
  const partial = { ...regional, status: "PARTIAL", reason: "HighVolumeSkipped", next_token_exhausted: false } as const;
  expect(projectAccountReads(plan, [receipt(), partial], next, 1, previous).rows[0]).toMatchObject({
    planned: 2,
    completed: 1,
    regions: [],
    result: "partial",
    last_full: before.rows[0]?.last_full,
  });
});

it("requires a completed receipt for each planned place and rejects unread declared endpoints", () => {
  const missing = projectAccountReads(plan, [receipt()], scan, 1, new Map()).rows[0];
  expect(missing).toMatchObject({ completed: 1, result: "partial", last_full: null });
  const empty = projectAccountReads(plan, [], scan, 1, new Map()).rows[0];
  expect(empty).toMatchObject({ completed: 0, result: "unavailable", last_full: null });
  const refused = {
    ...regional,
    declared: [{ code: ENDPOINT_REFUSED, subject: "ec2", counted: 1, total: 1, members_hash: "f".repeat(64) }],
  };
  expect(projectAccountReads(plan, [receipt(), refused], scan, 1, new Map()).rows[0]).toMatchObject({
    completed: 1,
    result: "partial",
    last_full: null,
  });
  const audit = { ...regional, collector: "eks-audit", region: undefined, cluster: "same-name" } as const;
  const cell = { collector: "eks-audit", account: ACCOUNT, session: "hub", cluster: audit.cluster } as const;
  const one = { ...plan, cells: [{ ...cell, region: "us-west-2" }] };
  expect(projectAccountReads(one, [audit], scan, 1, new Map()).rows[0]).toMatchObject({
    planned: 1,
    completed: 1,
    regions: ["us-west-2"],
    result: "complete",
  });
  const ambiguous = { ...one, cells: [...one.cells, { ...cell, region: "us-east-1" }] };
  expect(projectAccountReads(ambiguous, [audit], scan, 1, new Map()).rows[0]).toMatchObject({
    planned: 2,
    completed: 0,
    regions: [],
    result: "partial",
  });
});
