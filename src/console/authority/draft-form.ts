import type { AuthorityKind } from "../../authority/kernel/body.js";
import { escHtml } from "../../render/html-escape.js";

export function authorityDraftPath(kind: AuthorityKind): string {
  return kind === "genesis" ? "/genesis/draft" : `/authority/${kind}/draft`;
}

/** Build the form around controls already rendered by the page's editor. */
export function authorityDraftForm(
  kind: AuthorityKind,
  controls: string,
  className?: string,
  action = authorityDraftPath(kind),
): string {
  return draftPostForm(action, controls, className);
}

export function draftPostForm(action: string, controls: string, className?: string): string {
  const css = className === undefined ? "" : ` class="${escHtml(className)}"`;
  return `<form method="post" action="${escHtml(action)}"${css}>${controls}</form>`;
}
