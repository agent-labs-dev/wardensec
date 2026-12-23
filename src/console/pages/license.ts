import { displayCause } from "../display-reads.js";
import { readFailures } from "../words/read-failures.js";
// The license on the console ("Where the state is shown"; section 10). Everything shown comes from the kernel's
// LicenseStatus, which carries no licensee and no estate: they cannot reach a page. The console reads the license; it
// never decides anything with it here.

import type { LicenseFailure, LicenseKey } from "../../authority/kernel/license.js";
import {
  builtInLicenseKeys,
  entitlementsOf,
  type LicenseStatus,
  licenseKeysHorizon,
  usableLicenseKeys,
} from "../../authority/kernel/licstate.js";
import { dayInWords, daysLeft } from "../../notify/license.js";
import { errorInfo } from "../../obs/errors.js";
import { escHtml } from "../../render/escape.js";
import { planNameHtml } from "../data/plans.js";
import type { ConsoleLicenseRead, ConsoleResponse, RequestContext, Route } from "../types.js";
import { LICENSE_PILL_BEFORE } from "../words/onboarding.js";

/** section 10, the licence page sentence, word for word. */
export const LICENSE_SENTENCE =
  "Every license, including the free Watch license, allows signed changes to Warden's settings. Defend actions need a Defend license. Warden keeps watching in every license state.";

/** The design's sentence for a console that is watching only. */
export const WATCHING_ONLY_SENTENCE =
  "Warden keeps watching without a license. Changes to what it watches or does need one. Keys, approvers, stops and vetoes always work.";

const dateOf = (iso: string | undefined): string => dayInWords(Date.parse(iso ?? ""));

/** The pill's words. */
export function pillWords(read: ConsoleLicenseRead | null): string {
  if (read === null) return readFailures.license(displayCause("license") ?? "incomplete");
  const s = read.status;
  switch (s.state) {
    case "valid":
      return `Licensed until ${dateOf(s.license?.expires_at)}`;
    case "expiring": {
      const days = daysLeft(s, read.now) ?? 1;
      return `License expires in ${days} ${days === 1 ? "day" : "days"}`;
    }
    case "expired":
      return "License expired: watching only";
    case "unlicensed":
      return "Unlicensed: watching only";
    case "invalid":
      return "License not valid: watching only";
  }
}

/** The pill at the foot of the rail. */
export function licensePill(read: ConsoleLicenseRead | null): string {
  return `<a class="license-pill" href="/settings#licence">${escHtml(pillWords(read))}</a>`;
}

export { LICENSE_PILL_BEFORE };
export function licensePillBefore(): string {
  return `<a class="license-pill" href="/genesis">${escHtml(LICENSE_PILL_BEFORE)}</a>`;
}

/** The banner on every page while Warden is watching only; empty otherwise, and when the license is not read. */
export function licenseBanner(read: ConsoleLicenseRead | null): string {
  if (read === null) return "";
  const s = read.status;
  let lead: string;
  if (s.state === "expired") lead = `The license expired on ${dateOf(s.license?.expires_at)}.`;
  else if (s.state === "unlicensed") lead = "No license is installed.";
  else if (s.state === "invalid") lead = `The installed license is not valid (${s.reason ?? "malformed"}).`;
  else return "";
  return (
    `<div class="banner warn" data-license-banner="${s.state}" role="status"><details><summary><strong>${escHtml(lead)}</strong> Warden keeps watching.</summary>` +
    `<p>${escHtml(WATCHING_ONLY_SENTENCE)}</p></details><a href="/settings#licence">Add license</a></div>`
  );
}

// The verifier's checks in the order it makes them (LICENSE-FORMAT.md steps 1 to 9, then the product's binding check),
// each with the failure names it can produce.
const CHECKS: readonly { readonly words: string; readonly fails: readonly LicenseFailure[] }[] = [
  { words: "At most 16 KiB", fails: ["too_large"] },
  { words: "Three parts for WDL1 or five for WDL2", fails: ["malformed", "bad_prefix"] },
  { words: "Payload is strict JSON, version 1", fails: ["bad_payload", "unsupported_version"] },
  { words: "Signed by a key this release trusts", fails: ["unknown_key", "key_retired"] },
  {
    words: "Ed25519 signature verifies and WDL2 also verifies ML-DSA",
    fails: ["bad_signature_format", "bad_signature"],
  },
  { words: "Fields are well formed, term at most 400 days", fails: ["invalid_fields"] },
  { words: "Started", fails: ["not_yet_valid"] },
  { words: "Not expired", fails: ["expired"] },
  { words: "Names this install's account, or none", fails: ["wrong_hub_account"] },
];

function checksHtml(s: LicenseStatus): string {
  if (s.state === "unlicensed") return "<p>No license is installed, so there is nothing to check.</p>";
  const failed: LicenseFailure | null =
    s.state === "expired" ? "expired" : s.state === "invalid" ? (s.reason ?? "malformed") : null;
  // keys_unusable: nothing could be checked against a key list this release cannot use.
  const at =
    failed === "keys_unusable"
      ? -1
      : failed === null
        ? CHECKS.length
        : CHECKS.findIndex((c) => c.fails.includes(failed));
  const rows = CHECKS.map((c, i) => {
    const verdict =
      failed === "keys_unusable" || i > at ? "not reached" : i < at ? "passed" : `failed (${escHtml(failed ?? "")})`;
    return `<li>${escHtml(c.words)}: ${verdict}</li>`;
  }).join("");
  return `<ol class="checks">${rows}</ol>`;
}

function keysOf(read: ConsoleLicenseRead): readonly LicenseKey[] | null {
  return read.keys === undefined ? usableLicenseKeys(builtInLicenseKeys()) : read.keys;
}

function keyHtml(s: LicenseStatus, keys: readonly LicenseKey[] | null): string {
  if (s.license === undefined) return "";
  const k = keys?.find((x) => x.kid === s.license?.kid);
  const matched =
    k === undefined
      ? "not in this release's key list"
      : `matches this release's key, which vouches for licenses issued until ${k.notAfterMs === null ? "no date" : dayInWords(k.notAfterMs)}`;
  return `<tr><th>Key</th><td><code>${escHtml(s.license.kid)}</code>: ${escHtml(matched)}</td></tr>`;
}

function horizonHtml(keys: readonly LicenseKey[] | null): string {
  const horizon = keys === null ? null : licenseKeysHorizon(keys);
  return horizon === null
    ? `<p>${escHtml("This release's license keys cannot be used: it can verify no license until it is upgraded.")}</p>`
    : `<p>${escHtml(`This release can verify licenses issued until ${dayInWords(horizon)}. Upgrade before then to renew.`)}</p>`;
}

function turnedOff(s: LicenseStatus): string {
  const e = entitlementsOf(s);
  if (!e.policy_writes) return "This license allows neither signed settings changes nor new Defend actions.";
  return e.defend ? "This license includes Defend." : "This license does not include Defend.";
}

function fieldsHtml(s: LicenseStatus, keys: readonly LicenseKey[] | null): string {
  const l = s.license;
  if (l === undefined) return "";
  const features = (s.features ?? []).map(escHtml).join(", ");
  const account = l.hub_account_id === null ? "Not bound to an account" : `<code>${escHtml(l.hub_account_id)}</code>`;
  return `<table class="kv"><thead class="sr-only"><tr><th scope="col">Field</th><th scope="col">Value</th></tr></thead><tbody>
<tr><th>License</th><td><code>${escHtml(l.license_id)}</code></td></tr>
<tr><th>Plan</th><td>${planNameHtml(l.plan)}</td></tr>
${keyHtml(s, keys)}
<tr><th>Issued</th><td>${escHtml(dateOf(l.issued_at))}</td></tr>
<tr><th>Valid from</th><td>${escHtml(dateOf(l.not_before))}</td></tr>
<tr><th>Valid until</th><td>${escHtml(dateOf(l.expires_at))}</td></tr>
<tr><th>Account</th><td>${account}</td></tr>
<tr><th>Features</th><td>${features === "" ? "none" : features}</td></tr>
</tbody></table>`;
}

export function licenseExpiryHtml(s: LicenseStatus): string {
  const until = dateOf(s.license?.expires_at);
  if (s.state === "valid" || s.state === "expiring") {
    const what = entitlementsOf(s).defend ? "changes and Defend stop" : "changes stop";
    return `<p>${escHtml(`On ${until} ${what}. Warden keeps watching.`)}</p>`;
  }
  if (s.state === "expired") return `<p>${escHtml(`Expired on ${until}.`)}</p>`;
  return "";
}

/**
 * the licence's detail for Settings › Licence (behind Details): the decoded fields, the expiry and what stops
 * then, what the state turns off, and every check folded inside its own disclosure with the key horizon.
 */
export function licenseDetails(read: ConsoleLicenseRead): string {
  const s = read.status;
  const keys = keysOf(read);
  const watchingOnly = s.state === "expired" || s.state === "unlicensed" || s.state === "invalid";
  return `${fieldsHtml(s, keys)}
${licenseExpiryHtml(s)}
<p>${escHtml(turnedOff(s))}${watchingOnly ? ` ${escHtml(WATCHING_ONLY_SENTENCE)}` : ""}</p>
${horizonHtml(keys)}`;
}

/** Verification checks folded as a sibling disclosure under Settings › License (never nested inside Details). */
export function licenseChecksDisclosure(read: ConsoleLicenseRead): string {
  return `<details class="fold" data-license-checks><summary>Verification checks</summary>${checksHtml(read.status)}</details>`;
}

/** The read the chrome and the page share: the console's own fold, with a throw read as "not read". */
export async function readLicense(ctx: Pick<RequestContext, "deps">): Promise<ConsoleLicenseRead | null> {
  if (ctx.deps.license === undefined) return null;
  try {
    return await ctx.deps.license();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "license", error: errorInfo(e) });
    return null;
  }
}

// The licence lives in Settings › Licence; /license is kept one release as a redirect.
export const LICENSE_ROUTES: readonly Route[] = [
  {
    method: "GET",
    pattern: /^\/license$/,
    template: "/license",
    role: "viewer",
    handle: (): Promise<ConsoleResponse> => Promise.resolve({ status: 301, body: "", location: "/settings#licence" }),
  },
];
