import { type AccountReads, accountDenials } from "../../model/account-reads.js";
import { accountDenialWords } from "../../render/account-read-words.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";

export function accountReadDiagnoses(board: DashboardInput | null, reads: AccountReads | null | undefined): string {
  if (board === null || board.run.state === "FAILED") return "";
  const denied = accountDenials(reads?.rows, board.coverage.receipts);
  if (denied.size === 0) return "";
  const accounts = new Map(board.accounts.map((a) => [a.id, a]));
  const diagnosis = escHtml(accountDenialWords(reads?.management_hub === true));
  return `<ul class="read-gaps">${[...denied.keys()]
    .map((id) => `<li data-account-diagnosis>${accountCell(accounts.get(id) ?? { id })}. ${diagnosis}</li>`)
    .join("")}</ul>`;
}
