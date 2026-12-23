import { entitlementsOf, type LicenseStatus } from "../authority/kernel/licstate.js";
import { escHtml } from "../render/html-escape.js";
import { DEFEND_ACCESS_WORDS as W } from "./words/defend-access.js";

/** The site forwards this address to the deployment form. No install identifiers leave the console. */
export const DEFEND_ACCESS_URL = "https://wardensec.ai/defend-access";
/** The public demo's Defend page. */
export const DEFEND_DEMO_URL = "https://demo.wardensec.ai/defend";

/** The licence the fold shows, whatever its state. */
export function licenseIdOf(status: LicenseStatus | null | undefined): string | null {
  return status?.license?.license_id ?? null;
}

/** Whether new Defend work is locked: the licence in force does not include Defend. */
export function defendLocked(status: LicenseStatus): boolean {
  return !entitlementsOf(status).defend;
}

/** The licence and recorded demo links. */
export function defendAccessLinks(primary = true): string {
  const cls = primary ? "button primary" : "button";
  return `<p class="defend-access"><a class="${cls}" href="${escHtml(DEFEND_ACCESS_URL)}" rel="noopener">${escHtml(W.request)}</a> <a href="${escHtml(DEFEND_DEMO_URL)}" rel="noopener">${escHtml(W.demo)}</a></p><p class="muted">${escHtml(W.link_note)}</p>`;
}

/** The locked card: what Defend does, that it is locked, and the links. */
export function defendLockedCard(): string {
  return `<section class="card" data-defend-locked><h2>${escHtml(W.title)}</h2><p>${escHtml(W.what)}</p><p>${escHtml(W.locked)}</p>${defendAccessLinks()}</section>`;
}
