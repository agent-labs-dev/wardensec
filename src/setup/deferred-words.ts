import type { RowId } from "../install/checks/types.js";
import { INSTALL_ROWS } from "../install/contract.js";
import type { BoundCatalogue } from "./catalogue.js";
import type { PlanAct } from "./go-plan.js";
import type { Journal } from "./journal.js";

const CHECK_WORDS: Readonly<Record<RowId, string>> = {
  R1: "Console DNS verification",
  R3: "Capability verification",
  R4: "Install role verification",
  R5: "Private endpoint verification",
  R6: "Hub storage and alerts verification",
  R7: "Watched account access verification",
  R8: "Organization access verification",
  R9: "Cluster readiness verification",
  R10: "Notification verification",
  R11: "Scanner workload verification",
  R12: "Approver setup verification",
  R13: "First full scan verification",
};

export function checkWords(hosting: "ecs" | "eks", row: RowId): string {
  return hosting === "ecs" && row === "R9" ? "Fargate network verification" : CHECK_WORDS[row];
}

export type DeferredState = "waiting" | "unavailable" | "confirmed";

export function deferredNotice(
  hosting: "ecs" | "eks",
  row: RowId,
  state: Exclude<DeferredState, "confirmed">,
  verbose: boolean,
): string {
  if (!verbose && state === "waiting")
    return "Final checks for applied steps run when the console is ready. No action needed.";
  const label = verbose ? `${row} ${checkWords(hosting, row)}` : checkWords(hosting, row);
  return state === "waiting"
    ? `${label} is pending. Setup checks it after the console endpoint is ready.`
    : `${label} is unavailable on ${hosting.toUpperCase()}.`;
}

const noticeStatus = (state: DeferredState): string => `go deferred check ${state}`;

/** Scope each notice to its approved plan and keep the latest state using the existing journal format. */
export function deferredNoticeJournal(
  journal: Journal,
  sha: string,
  now: () => number,
  ...outputs: ((lines: readonly string[]) => void)[]
) {
  return (id: string, row: RowId, state: DeferredState, lines: readonly string[]): void => {
    const latest = journal
      .lines()
      .filter(
        (line) =>
          line.event === "shown" &&
          line.plan_sha256 === sha &&
          line.act_id === id &&
          line.row === row &&
          line.status?.startsWith("go deferred check "),
      )
      .at(-1);
    if (latest?.status === noticeStatus(state) || (latest === undefined && state === "confirmed")) return;
    if (lines.length > 0) for (const write of outputs) write(lines);
    journal.append({ act_id: id, event: "shown", plan_sha256: sha, row, status: noticeStatus(state) }, new Date(now()));
  };
}

// These rows read through the console endpoint. Until it exists, only the step's own write and readback can settle.
export function deferredRowsFor(catalogue: BoundCatalogue, acts: readonly PlanAct[]) {
  const rows = new Map<string, RowId>();
  for (const act of acts) {
    if (act.id === "A10") break;
    const check = catalogue.acts.find((entry) => entry.id === act.id)?.verifiedBy;
    const row = INSTALL_ROWS.find(({ id }) => id === check);
    if (act.does === "stack" && row) rows.set(act.id, row.id);
  }
  return rows;
}
