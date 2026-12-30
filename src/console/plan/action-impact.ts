import { ADMIN_WORDS, STOPS_IDENTITY } from "../../defend/impact-words.js";
import { escHtml } from "../../render/escape.js";

const notConfirmed = (accounts: string): string =>
  `<p class="warn" data-admin-row="not_confirmed">${escHtml(ADMIN_WORDS.action.replace("{accounts}", () => accounts))}</p>`;

/**
 * Who can still administer the account, for actions signed outside a plan of the case. `complete` is false when the
 * items do not name everything the signature covers: then nothing is known, and the row says so.
 */
export function actionAdminHtml(items: readonly Record<string, unknown>[], complete = true): string {
  if (!complete || items.length === 0) return notConfirmed(ADMIN_WORDS.action_accounts);
  const accounts = items
    .filter((it) => (STOPS_IDENTITY as readonly unknown[]).includes(it.action))
    .map((it) => String((it.target as { readonly account?: unknown }).account));
  if (accounts.length > 0) return notConfirmed(`account ${[...new Set(accounts)].join(" and ")}`);
  return items.some((it) => it.action === "aws.iam.access_key.deactivate")
    ? `<p class="muted" data-admin-row="keys">${escHtml(ADMIN_WORDS.action_key)}</p>`
    : "";
}
