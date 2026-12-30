import { inventoryPriceBasis, inventorySubtotalIncomplete, MANAGEMENT_BILL_NOTE } from "../../footprint/list-prices.js";
import { withheldIdWords } from "../../footprint/physical-id-words.js";
import { CENSUS_DEADLINE } from "../../footprint/record.js";
import { taskRevisionLines } from "../../footprint/survivors.js";
import { detailWords } from "../../state/optional-details.js";
import { readFailures } from "../words/read-failures.js";
// The Footprint sections: every resource the install runs, grouped by place, with why it is there, what it costs a
// month and what uninstall does with it; the totals at the top, a drift banner, and the link to the install's AWS
// application.

import { PRICES, regionalRates } from "../../footprint/list-prices.js";
import { NO_SCAN_INVENTORY } from "../../footprint/read.js";
import type { FootprintRow, InstallInventory, MissingRow } from "../../footprint/record.js";
import { isAwsPlace, type Place } from "../../footprint/record.js";
import { inventoryHosting } from "../../footprint/where.js";
import { type WhyId, whySentence } from "../../footprint/why.js";
import {
  CLUSTER_PREREQUISITES,
  CLUSTER_PREREQUISITES_MEASURED,
  CLUSTER_PREREQUISITES_TITLE,
} from "../../install/kube/prerequisites.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { money as usd } from "../home/costs.js";
import { discloseSentences } from "../html.js";
import { terminalCommand } from "../terminal-command.js";
import { configWords, FOOTPRINT_CARD_WORDS, FOOTPRINT_NOT_READ } from "../words/proactive.js";
import { isoDateTimeWords } from "../words/when.js";

// Agrees with the running costs above it, which price the release's templates meanwhile.
export const FOOTPRINT_NOT_YET = `${NO_SCAN_INVENTORY} Running costs are estimates from the release templates.`;
export { FOOTPRINT_NOT_READ };

/** the two controllers the chart relies on and does not install, in their fixed words, on every state. */
export function prerequisitesHtml(): string {
  const items = CLUSTER_PREREQUISITES.map((p) => `<li>${escHtml(p.listed)}</li>`).join("");
  return `<section class="card" data-footprint-prerequisites><h3>${escHtml(CLUSTER_PREREQUISITES_TITLE)}</h3><ul>${items}</ul><details class="fold"><summary>How setup checks them</summary><p>${escHtml(CLUSTER_PREREQUISITES_MEASURED)}</p></details></section>`;
}

export type FootprintRead =
  | { readonly kind: "inventory"; readonly inventory: InstallInventory }
  | { readonly kind: "none" }
  | { readonly kind: "unread" };

const OWN_NAME = /^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,252}$/;

const money = (n: number | null): string => (n === null ? "not priced" : usd(n));
const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

const FATE_WORDS: Readonly<Record<FootprintRow["uninstall"], string>> = {
  removed: "removed",
  retained_ledger: "kept with the signed record",
  removed_when_acts_end: "removed when its action ends",
  removed_when_unused: "Removed when unused",
  keeper_task: "a person decides",
};
const STATE_WORDS: Readonly<Record<FootprintRow["state"], string>> = {
  present: "",
  not_read: "outside this full scan",
  recorded: "recorded by Defend, without a live check",
};

function nameHtml(r: { name: string; quarantined?: boolean }): string {
  return r.quarantined === true || !OWN_NAME.test(r.name) ? untrustedHtml(r.name) : `<code>${escHtml(r.name)}</code>`;
}

function whyHtml(why: WhyId | null, hosting: "ecs" | undefined): string {
  return why === null ? '<span class="muted">No template declares it.</span>' : escHtml(whySentence(why, hosting));
}

/** The hub's home Region as the inventory places the hub's own stack; null when no inventory names one. */
export function hubRegionOf(read: FootprintRead): string | null {
  if (read.kind !== "inventory") return null;
  const hub = read.inventory.rows.find((r) => r.part === "hub" && isAwsPlace(r.place) && r.place.region !== "");
  return hub !== undefined && isAwsPlace(hub.place) ? hub.place.region : null;
}

export function placeLabel(p: Place, hub: string | null): string {
  if (isAwsPlace(p)) {
    const where = p.region === "" ? "" : `, ${p.region}`;
    return `${p.account === hub ? "Warden's account" : "Account"} ${p.account}${where}`;
  }
  return p.namespace === null
    ? `Cluster ${p.cluster}, cluster-wide`
    : `Namespace ${p.namespace} in cluster ${p.cluster}`;
}

const placeKey = (p: Place): string =>
  isAwsPlace(p) ? `0|${p.account}|${p.region}` : `1|${p.cluster}|${p.namespace === null ? "" : `~${p.namespace}`}`;

function hubOf(inv: InstallInventory): string | null {
  const hub = inv.rows.find((r) => r.part === "hub" && isAwsPlace(r.place));
  return hub !== undefined && isAwsPlace(hub.place) ? hub.place.account : null;
}

/** A resource's kind as a person reads it: the AWS or Kubernetes type, with a settings object named for what it is. */
function kindLabel(kind: string): string {
  return /^k8s:[^/]*\/ConfigMap$/.test(kind) ? "Kubernetes settings object" : kind;
}

function rowHtml(r: FootprintRow, hosting: "ecs" | undefined): string {
  const state = STATE_WORDS[r.state];
  const withheld = withheldIdWords(r.id);
  const mark = state === "" ? "" : ` <span class="muted" data-state="${escHtml(r.state)}">(${escHtml(state)})</span>`;
  return `<tr data-kind="${escHtml(r.kind)}"><td>${nameHtml(r)}${mark}${withheld ? ` — ${escHtml(withheld)}` : ""}<p class="muted"><code>${escHtml(kindLabel(r.kind))}</code></p></td><td>${whyHtml(r.why, hosting)}</td><td class="num">${escHtml(money(r.usd_month))}<p class="muted">${escHtml(r.usd_basis)}</p></td><td>${escHtml(FATE_WORDS[r.uninstall])}</td></tr>`;
}

const HEAD = '<thead><tr><th>Resource</th><th>Why</th><th class="num">A month</th><th>On uninstall</th></tr></thead>';

function groupsHtml(inv: InstallInventory, hosting: "ecs" | undefined): string {
  const hub = hubOf(inv);
  const groups = new Map<string, { place: Place; rows: FootprintRow[] }>();
  for (const r of inv.rows) {
    const k = placeKey(r.place);
    const g = groups.get(k) ?? { place: r.place, rows: [] };
    g.rows.push(r);
    groups.set(k, g);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, g]) => {
      const sum = g.rows.reduce((s, r) => s + (r.usd_month ?? 0), 0);
      const p = g.place;
      // A namespace in a heading is drawn as a name: the chart's own, or the namespace a Defend record names.
      const heading =
        isAwsPlace(p) || p.namespace === null
          ? escHtml(placeLabel(p, hub))
          : `Namespace ${nameHtml({ name: p.namespace })} in cluster ${escHtml(p.cluster)}`;
      // Each place folds behind its count and its month: the page reads as the list of places, and a place's
      // every resource is one click away.
      // A place whose every resource is priced at nothing says so in words, never "$0.00 a month"; one with
      // rows no price is known for says how many, so its sum never reads as the whole.
      const unpriced = g.rows.filter((r) => r.usd_month === null).length;
      const month =
        unpriced === 0 && sum === 0
          ? "no charge of their own"
          : `${money(Math.round(sum * 100) / 100)} a month${unpriced === 0 ? "" : `, ${unpriced} not priced`}`;
      return `<details class="card footprint-place" data-place="${escHtml(placeKey(g.place))}"><summary><h3>${heading}</h3><span class="muted">${escHtml(plural(g.rows.length, "resource"))}, ${escHtml(month)}</span></summary><div class="scroll"><table class="footprint-rows">${HEAD}<tbody>${g.rows.map((r) => rowHtml(r, hosting)).join("")}</tbody></table></div></details>`;
    })
    .join("");
}

/**
 * What the install is priced for, read from its own rows: the zones its interface endpoints span (each priced per
 * zone), whether Defend's stack is there, the accounts and regions, and the member accounts' stacks.
 */
export function installConfig(inv: InstallInventory, chosen = false): Parameters<typeof configWords>[0] {
  // Each endpoint row is priced at its own Region's rate, so its zones are read back at that rate.
  const perZone = (place: Place) =>
    ((isAwsPlace(place) ? regionalRates(place.region)?.interfaceEndpointHourPerAz : undefined) ??
      PRICES.interfaceEndpointHourPerAz) * PRICES.hoursPerMonth;
  const zones = inv.rows
    .filter((r) => r.kind === "AWS::EC2::VPCEndpoint" && (r.usd_month ?? 0) > 0)
    .map((r) => Math.round((r.usd_month ?? 0) / perZone(r.place)));
  const members = new Set(
    inv.rows
      .filter((r) => (r.part === "member" || r.part === "member-defend") && isAwsPlace(r.place))
      .map((r) => `${r.origin}|${isAwsPlace(r.place) ? r.place.account : ""}`),
  );
  return {
    zones: zones.length === 0 ? null : Math.max(...zones),
    defend: inv.rows.some((r) => r.part === "defend" || r.part === "member-defend") ? true : chosen ? "chosen" : false,
    accounts: inv.totals.accounts,
    regions: inv.totals.regions,
    member_stacks: members.size,
  };
}

/**
 * Whether the scan read a cluster: a resource it found at a cluster place. The scheduled full scan does not read the
 * chart, so its pod count is a count of nothing and is said as not read.
 */
function clusterRead(inv: InstallInventory): boolean {
  return inv.rows.some((r) => !isAwsPlace(r.place) && r.state === "present");
}

function totalsHtml(inv: InstallInventory, chosen: boolean, hosting: "ecs" | undefined, standalone: boolean): string {
  const t = inv.totals;
  // An ECS install runs tasks, not pods: no pod count is said.
  const pods =
    hosting === "ecs"
      ? ""
      : `; ${clusterRead(inv) ? `${plural(t.pods, "pod")} running` : "pods not read by this scan because cluster data is missing. Review Runs"}`;
  const billRead = !t.usd_month_usage_note.includes(MANAGEMENT_BILL_NOTE);
  const billed =
    !billRead || t.usd_billed_last_30d === null
      ? ""
      : ` Billed over the last 30 days by the install's cost tag: <b>${escHtml(money(t.usd_billed_last_30d))}</b>.`;
  const unbilled =
    billRead && t.usd_billed_last_30d === null
      ? `<p class="muted">${readFailures.billing("incomplete").trim()} <a href="/runs">Open Runs</a></p>`
      : "";
  const lead = standalone
    ? `<p class="money" data-tour="cost"><b>${escHtml(money(t.usd_month_fixed))}</b><span>${inventorySubtotalIncomplete(t.usd_month_usage_note) ? " incomplete monthly subtotal" : " a month at list price"}</span></p>`
    : "";
  return `<div class="cost-head footprint-totals">${lead}<p class="footprint-config" data-footprint-config>${escHtml(configWords(installConfig(inv, chosen)))}</p><p class="muted">${escHtml(`${plural(inv.rows.length, "resource")} in ${plural(t.stacks, "stack")}, ${plural(t.accounts, "account")} and ${plural(t.regions, "region")}${pods}.`)}${billed}</p>${unbilled}${discloseSentences(inventoryPriceBasis(t.usd_month_usage_note), "Pricing assumptions", { className: "muted" })}<p class="muted">${escHtml(`Read by the full scan at ${isoDateTimeWords(inv.at)}.`)}</p></div>`;
}

// The inventory's release field is the scanner package's own version, not the release the install adopted, so the
// totals name no version: Install › Version reads the adopted one.

function driftBanner(inv: InstallInventory): string {
  const u = inv.drift.unexpected.length;
  const m = inv.drift.missing.length;
  // A place the scan could not read is a place drift was not checked in: "nothing has drifted" is only said of a whole
  // read.
  const n = inv.unread.length;
  const unchecked =
    n === 0
      ? ""
      : `${escHtml(FOOTPRINT_CARD_WORDS.unlisted_banner(plural(n, "place")))} <a href="#footprint-unread">See where</a>`;
  if (u === 0 && m === 0)
    return n === 0
      ? '<p class="footprint-drift-none">Nothing has drifted from what the release declares.</p>'
      : `<p class="banner warn" role="status" data-footprint-unchecked>${unchecked}</p>`;
  const parts: string[] = [];
  if (u > 0) parts.push(`${plural(u, "object")} that no template declares`);
  if (m > 0) parts.push(`${plural(m, "declared resource")} not found`);
  const also = n === 0 ? "" : ` ${unchecked}`;
  return `<p class="banner warn" role="alert" data-footprint-drift>Drift: ${escHtml(parts.join(", and "))}. <a href="#footprint-drift">See the drift</a>${also}</p>`;
}

function missingHtml(r: MissingRow, hosting: "ecs" | undefined): string {
  return `<tr><td>${OWN_NAME.test(r.name) ? nameHtml(r) : driftValue(r.name)}<p class="muted"><code>${escHtml(r.kind)}</code></p></td><td>${escHtml(placeLabel(r.place, null))}</td><td>${whyHtml(r.why, hosting)}</td></tr>`;
}

// Keep name isolation, link withholding and control-character markers. Use quotation marks for
// inventory values and allow room for a full resource identifier, including its distinguishing tail.
function driftValue(value: string): string {
  return untrustedHtml(value, { max: 2048 }).replace("‹", "“").replace("›", "”");
}

function unexpectedHtml(r: FootprintRow): string {
  // Always the untrusted path: the name and id are whatever the object's maker chose.
  const where = isAwsPlace(r.place) ? escHtml(placeLabel(r.place, null)) : `Cluster ${escHtml(r.place.cluster)}`;
  return `<tr data-kind="${escHtml(r.kind)}"><td>${driftValue(r.name)}<p class="muted"><code>${escHtml(r.kind)}</code></p></td><td>${where}</td><td>${withheldIdWords(r.id) ?? driftValue(r.id)}</td></tr>`;
}

function driftHtml(inv: InstallInventory, hosting: "ecs" | undefined): string {
  const { unexpected, missing } = inv.drift;
  if (unexpected.length === 0 && missing.length === 0) return "";
  const u =
    unexpected.length === 0
      ? ""
      : `<h3>Not declared by any template</h3><p class="muted">These carry the install's tag or label, or sit in its stacks. Their names are shown as found, not as Warden's words.</p><div class="scroll"><table class="footprint-unexpected"><thead><tr><th>Found</th><th>Where</th><th>Id</th></tr></thead><tbody>${unexpected.map(unexpectedHtml).join("")}</tbody></table></div>`;
  const m =
    missing.length === 0
      ? ""
      : `<h3>Declared but not found</h3><div class="scroll"><table class="footprint-missing"><thead><tr><th>Resource</th><th>Where</th><th>Why</th></tr></thead><tbody>${missing.map((r) => missingHtml(r, hosting)).join("")}</tbody></table></div>`;
  return `<section class="card" id="footprint-drift"><h2>Drift</h2>${u}${m}</section>`;
}

function unreadHtml(inv: InstallInventory): string {
  if (inv.unread.length === 0) return "";
  const hub = hubOf(inv);
  const items = inv.unread
    .map(
      (g) =>
        `<li>${escHtml(placeLabel(g.place, hub))} <span class="muted">(${escHtml(FOOTPRINT_CARD_WORDS.unlisted_source[g.source] + (g.stack === undefined ? "" : `: ${g.stack === CENSUS_DEADLINE ? "stack census reached the stage deadline" : g.stack}`))})</span></li>`,
    )
    .join("");
  // One line with the count; the places fold under it, since a hub with every Region read only by tag lists dozens.
  const n = inv.unread.length;
  return `<details class="footprint-unread" id="footprint-unread" data-footprint-unread><summary>${escHtml(FOOTPRINT_CARD_WORDS.unlisted_summary(plural(n, "place")))}</summary><p>${escHtml(FOOTPRINT_CARD_WORDS.unlisted_note)}</p><ul>${items}</ul></details>`;
}

/** The install's AWS application in the AWS console, or null when the inventory did not read it. */
export function applicationUrl(inv: InstallInventory): string | null {
  const a = inv.application;
  if (a === null || !/^[a-z]{2}(-[a-z]+)+-[0-9]$/.test(a.region) || !/^[a-z0-9]{26}$/.test(a.id)) return null;
  return `https://${a.region}.console.aws.amazon.com/myapplications/home?region=${a.region}#/applications/${a.id}`;
}

// `priced`: supplied by Install, which already shows a cost card even without a running cost estimate.
// Omit it for the standalone inventory. `configured`: the loaded config's hosting;
// without it the inventory's own stacks say it. An ECS install has no cluster controllers to rely on.
export function footprintSections(read: FootprintRead, priced?: boolean, chosen = false, configured?: "ecs"): string {
  const hosting = configured ?? (read.kind === "inventory" ? inventoryHosting(read.inventory) : undefined);
  const open = '<section class="footprint-inventory" id="footprint-inventory" data-footprint>';
  const head = `<h2 id="every-resource">Resource inventory</h2><p class="lede">Resources recorded by the full scan, with their list-price estimates.</p>`;
  const needs = hosting === "ecs" ? "" : prerequisitesHtml();
  if (read.kind === "none") {
    const words = priced !== false ? FOOTPRINT_NOT_YET : FOOTPRINT_CARD_WORDS.none_unpriced;
    return `${open}${head}${needs}<p>${escHtml(words)}</p></section>`;
  }
  if (read.kind === "unread") {
    return `${open}${head}${needs}<p class="warn">${escHtml(FOOTPRINT_NOT_READ)}</p><p>${terminalCommand(["footprint"])}</p></section>`;
  }
  const inv = read.inventory;
  const certificates =
    (inv.inventory_listing_gap ? `<p class="warn">${escHtml(inv.inventory_listing_gap)}</p>` : "") +
    (inv.certificate_details_unread
      ? `<p class="warn">Certificate details ${escHtml(detailWords(inv.certificate_details_unread))}</p>`
      : "") +
    (inv.stranded_certificates ?? [])
      .map((arn) => `<p>Stranded certificate: <code>${escHtml(arn)}</code></p>`)
      .join("");
  const revisions = taskRevisionLines(inv)
    .map((line) => `<p>${escHtml(line)}</p>`)
    .join("");
  const url = applicationUrl(inv);
  const app =
    url === null
      ? ""
      : `<p class="footprint-app"><a href="${escHtml(url)}" rel="noopener noreferrer" target="_blank">Open the install's AWS application</a> to see the resources AWS associates with it.</p>`;
  return `${open}${head}${needs}${revisions}${driftBanner(inv)}${totalsHtml(inv, chosen, hosting, priced === undefined)}${app}${certificates}${unreadHtml(inv)}${groupsHtml(inv, hosting)}${driftHtml(inv, hosting)}</section>`;
}
