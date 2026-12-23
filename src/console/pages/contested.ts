import { ACT_STATE_WORDS } from "../../defend/act-state-words.js";
import { escHtml } from "../../render/html-escape.js";
import type { LiveRow } from "./defend.js";

/** Each contested action links to its evidence, including when several items share the action. */
export function contestedActionRows(rows: readonly LiveRow[]): string[] {
  const ids = new Set(rows.filter((row) => row.state === "contested").map((row) => row.act12));
  return [...ids].map(
    (id) =>
      `<p><a href="/defend/a/${escHtml(id)}"><code>${escHtml(id)}</code></a> ${escHtml(ACT_STATE_WORDS.contested)}</p>`,
  );
}
