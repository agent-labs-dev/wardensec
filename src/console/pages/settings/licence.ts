import { entitlementsOf } from "../../../authority/kernel/licstate.js";
import { dayInWords } from "../../../notify/license.js";
import { escHtml } from "../../../render/html-escape.js";
import { authorityDraftForm, authorityDraftPath } from "../../authority/draft-form.js";
import { planNameHtml } from "../../data/plans.js";
import { displayCause } from "../../display-reads.js";
import type { ConsoleLicenseRead } from "../../types.js";
import { featureListWords, LICENCE_WORDS, SETTINGS_PAGE } from "../../words/settings.js";
import { LICENSE_SENTENCE, licenseChecksDisclosure, licenseDetails, licenseExpiryHtml, pillWords } from "../license.js";
import type { RowAccess } from "./row.js";

// Settings › Licence.

/** The draft route a licence form posts to. */
export const LICENCE_DRAFT_ACTION = authorityDraftPath("license.install");

function addForm(intent: string, hasLicense: boolean): string {
  const label = hasLicense ? LICENCE_WORDS.replace : LICENCE_WORDS.add;
  const hint = hasLicense ? `<p class="hint">${escHtml(LICENCE_WORDS.replace_hint)}</p>` : "";
  return `<details class="setting-change" id="s-licence-change"><summary class="button">${label}</summary>${hint}${authorityDraftForm("license.install", `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="class" value="restraint"><label for="s-licence-text">${LICENCE_WORDS.paste}</label><textarea id="s-licence-text" name="license" rows="3" autocomplete="off" autocapitalize="off" maxlength="16384" required spellcheck="false"></textarea><label for="s-licence-file">${LICENCE_WORDS.upload}</label><input type="file" id="s-licence-file" accept=".wdl,.wdl2,.txt,text/plain" data-fill="license"><label for="s-licence-note">${LICENCE_WORDS.why}</label><input type="text" id="s-licence-note" name="note" maxlength="200" placeholder="Why update this license?" required><div class="button-row"><button type="submit" class="primary">${LICENCE_WORDS.review}</button></div>`, "policy-form")}</details>`;
}

/** The Licence section's content. */
export function licenceSection(read: ConsoleLicenseRead | null, access: RowAccess, deployment = ""): string {
  const hasLicense = read?.status.license !== undefined;
  const add = access.kind === "keeper" ? addForm(access.intent, hasLicense) : `<p>${escHtml(LICENCE_WORDS.viewer)}</p>`;
  if (read === null) {
    return `<div class="setting" id="s-licence"><p class="setting-value">${escHtml(LICENCE_WORDS.not_read(displayCause("license")))}</p>${deployment}${add}</div>`;
  }
  const s = read.status;
  const l = s.license;
  const features = s.features ?? [];
  const featureWords =
    entitlementsOf(s).policy_writes && features.length > 0
      ? escHtml(featureListWords(features))
      : escHtml(LICENCE_WORDS.no_features);
  const rows =
    l === undefined
      ? `<p class="setting-value">${escHtml(LICENCE_WORDS.none)}</p>`
      : `<dl class="kv"><dt>${LICENCE_WORDS.plan}</dt><dd>${planNameHtml(l.plan)}</dd><dt>${LICENCE_WORDS.features}</dt><dd>${featureWords}</dd><dt>${LICENCE_WORDS.ends}</dt><dd>${escHtml(dayInWords(Date.parse(l.expires_at)))}</dd></dl>`;
  const verified =
    l === undefined
      ? ""
      : s.state === "valid" || s.state === "expiring"
        ? `<p data-license-verdict>${escHtml(l.hub_account_id === null ? LICENCE_WORDS.verified_not_bound : LICENCE_WORDS.verified_ok)}</p>`
        : `<p class="warn" data-license-verdict>${escHtml(LICENCE_WORDS.verified_bad)}</p>`;
  const expiry = l === undefined ? "" : licenseExpiryHtml(s);
  return `<div class="setting" id="s-licence"><div class="setting-head"><h3>${escHtml(pillWords(read))}</h3></div>${rows}${expiry}${verified}${deployment}<p class="lede">${escHtml(LICENSE_SENTENCE)}</p>${add}<details class="setting-details"><summary>${SETTINGS_PAGE.details}</summary>${licenseDetails(read)}</details>${licenseChecksDisclosure(read)}</div>`;
}
