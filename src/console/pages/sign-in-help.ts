import { escHtml } from "../../render/escape.js";
import { COPY_JS } from "../client.js";
import { MARK, standalonePage, WORDMARK } from "../html.js";
import { commandBlock, OPERATOR_SESSION } from "../terminal-command.js";
import type { ConsoleResponse } from "../types.js";
import { SIGN_IN_HELP_WORDS as W } from "../words/sign-in-help.js";

/** Unauthenticated sign-in guide served at GET /sign-in-help; identical for every install, with zero install facts. */
export function renderSignInHelp(nonce: string): ConsoleResponse {
  const checklist = W.have_ready_items.map((item) => `<li>${escHtml(item)}</li>`).join("");
  const body = [
    `<p class="sidebar-brand">${MARK}${WORDMARK}</p>`,
    `<section class="card" aria-label="Check address"><h2>${escHtml(W.verify_heading)}</h2><p>${escHtml(W.verify_body)}</p></section>`,
    `<section class="card" aria-label="First sign-in"><h2>${escHtml(W.first_sign_in_heading)}</h2><p>${escHtml(W.first_sign_in_intro)}</p><h3>${escHtml(W.have_ready_heading)}</h3><ol>${checklist}</ol><p>${escHtml(W.installer_only)}</p></section>`,
    `<section class="card" aria-label="Locked out or expired password"><h2>${escHtml(W.locked_out_heading)}</h2><p>${escHtml(W.reissue_unused_before)} ${commandBlock(W.reissue_unused_cmd, OPERATOR_SESSION)}</p><p>${escHtml(W.reissue_used_before)} ${commandBlock(W.reissue_used_cmd, OPERATOR_SESSION)}</p><p>${escHtml(W.reissue_used_after)}</p></section>`,
    `<script nonce="${escHtml(nonce)}">(function(doc){${COPY_JS}})(document);</script>`,
    `<p><a class="button" href="/">${escHtml(W.open_console)}</a></p>`,
  ].join("");
  return standalonePage(nonce, 200, W.title, body);
}
