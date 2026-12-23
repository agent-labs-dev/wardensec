import type { AlgorithmResult } from "../pq/classify.js";
import { coverageSurfaces } from "../pq/coverage.js";
import { parentKey } from "../pq/evidence.js";
import { type AlbPostQuantumReport, NLB_SURFACE } from "../run/pq-alb.js";
import type { ApiEndpointPostQuantumReport } from "../run/pq-api-endpoints.js";
import type { CloudFrontPostQuantumReport } from "../run/pq-cloudfront.js";
import type { LoadBalancerPostQuantumReport } from "../run/pq-load-balancers.js";
import { LISTENER_POLICIES } from "../verifier/actions/table.js";
import { localReportDocument } from "./dashboard.js";
import { escHtml } from "./html-escape.js";
import { apiEndpointCertificateReferences, renderApiEndpointSections } from "./pq-api-endpoints.js";
import { renderCloudFrontSections } from "./pq-cloudfront.js";
import { renderPostQuantumRemedies } from "./pq-remedies.js";

const TITLE = "Watch post-quantum readiness";
type ListenerFinding = AlbPostQuantumReport["listeners"][number];

function proposedPolicies(row: ListenerFinding): readonly string[] {
  return row.surfaceId === NLB_SURFACE ? LISTENER_POLICIES.network : LISTENER_POLICIES.application;
}

function configuredRemedy(row: ListenerFinding): boolean {
  const policy = row.finding.evidence.configured?.policyName;
  return policy !== undefined && policy === row.policy?.Name && proposedPolicies(row).includes(policy);
}

function candidate(row: ListenerFinding): boolean {
  if (configuredRemedy(row) || row.hybridPolicy) return false;
  if (row.surfaceId === NLB_SURFACE) return row.documentedPolicyName !== undefined;
  const versions = row.policy?.SslProtocols;
  return versions?.some((protocol) => /^(SSLv3|TLSv1(\.[012])?)$/.test(protocol)) ?? false;
}

function networkMutualTls(settings: AlbPostQuantumReport["listeners"][number]["mutualAuthentication"]): string {
  const fields = [
    ["Mode", settings?.Mode],
    ["Trust store", settings?.TrustStoreArn],
    ["Ignore expired client certificates", settings?.IgnoreClientCertificateExpiry],
    ["Advertise trust store CA names", settings?.AdvertiseTrustStoreCaNames],
    ["Trust store association status", settings?.TrustStoreAssociationStatus],
  ] as const;
  return `<details><summary>Mutual TLS</summary><dl>${fields
    .map(([label, value]) => `<dt>${label}</dt><dd>${value == null ? "Not returned" : code(String(value))}</dd>`)
    .join("")}</dl></details>`;
}

function code(value: string): string {
  return `<code>${escHtml(value)}</code>`;
}

function status(value: string): string {
  return escHtml(value.replaceAll("-", " "));
}

const MATCH_RANK = {
  unknown: 0,
  flagged: 1,
  "not-listed": 2,
  "below-target": 3,
  interim: 4,
  target: 5,
} satisfies Record<AlgorithmResult["match"], number>;

function endClasses(choices: readonly AlgorithmResult[]) {
  const matches = choices.map(({ match }) => match);
  if (!matches.length || matches.includes("unknown")) return { best: "unknown", weakest: "unknown" };
  matches.sort((a, b) => MATCH_RANK[b] - MATCH_RANK[a]);
  return { best: matches[0] ?? "unknown", weakest: matches.at(-1) ?? "unknown" };
}

function unreadInputCount(count: number): string {
  return count > 0 ? `<p>At least ${count} ${count === 1 ? "input" : "inputs"} not read</p>` : "";
}

export function renderPostQuantumReport(
  report:
    | AlbPostQuantumReport
    | LoadBalancerPostQuantumReport
    | CloudFrontPostQuantumReport
    | ApiEndpointPostQuantumReport,
): string {
  const { coverage, listeners } = report;
  const classic = "classicListeners" in report ? report.classicListeners : [];
  const multiSurface = "classicListeners" in report;
  const requested = new Set(coverage.surfaces.map(({ surface }) => surface.id));
  const cloudFront = "cloudFrontViewers" in report ? report : undefined;
  const apiEndpoints = "apiDefaultEndpoints" in report ? report : undefined;
  const assets = new Set([
    ...listeners.flatMap(({ finding }) => finding.declarations?.map(({ resource }) => resource) ?? []),
    ...classic.map(({ region, loadBalancer }) => `${region}/${loadBalancer}`),
  ]);
  const offProfile = new Set(
    listeners
      .filter(({ classification }) =>
        classification.configured.choices.some(({ match }) => match !== "target" && match !== "unknown"),
      )
      .flatMap(({ finding }) => finding.declarations?.map(({ resource }) => resource) ?? []),
  );
  const legacy = listeners.filter(candidate);
  const certs =
    listeners.reduce((sum, row) => sum + row.certificateFindings.length, 0) +
    classic.filter(({ certificateReference }) => certificateReference).length +
    (cloudFront?.cloudFrontViewers.filter(({ certificateSource }) => certificateSource !== "unknown").length ?? 0) +
    (apiEndpoints ? apiEndpointCertificateReferences(apiEndpoints) : 0);
  const gaps = coverage.surfaces.flatMap((surface) => surface.gaps);
  const outside = coverageSurfaces.filter(({ id }) => !requested.has(id));
  const sections = [
    ["Assets with documented off-profile key establishment groups", offProfile.size],
    ["Assets with listener evidence to review", assets.size],
    ["Findings with a proven reversible policy change", 0],
    ["Listeners with a guided policy change", legacy.length],
    ["Listeners with no documented remedy from available evidence", listeners.length - legacy.length + classic.length],
    ["Certificate references awaiting algorithm evidence", certs],
    ["Assets with observed off-profile use", 0],
    ["Coverage gaps", gaps.length + outside.length + certs],
  ] as const;
  const heading = `<header><h1>${TITLE}</h1><p>Findings are compared with the published post-quantum algorithm suites.</p>
<p>Traffic was not observed. This report describes what the ${cloudFront ? "endpoints" : "listeners"} are configured to offer.</p></header>`;
  const counters = sections
    .map(([label, count]) => `<div class="ratio"><dt>${label}</dt><dd class="num">${count}</dd></div>`)
    .join("");
  const coverageCells = coverage.surfaces.flatMap(({ surface, cells }) =>
    cells.map((cell) => ({ ...cell, surfaceName: surface.surface })),
  );
  const cells = coverageCells
    .map(
      (cell) =>
        `<tr><th scope="row">${escHtml(cell.location.scope === "regional" ? cell.location.region : cell.location.scope)}</th>
<td>${multiSurface ? `${escHtml(cell.surfaceName)} · ` : ""}${escHtml(cell.operation)}</td><td>${status(cell.status)}</td>
<td>${escHtml([...new Set(cell.outcomes.flatMap(({ reason }) => (reason ? [reason] : [])))].join("; ") || "—")}
${unreadInputCount(cell.unreadInputs)}</td></tr>`,
    )
    .join("");
  const exclusions = report.excluded
    .map(
      ({ arn, region, reason }) => `<li>${code(arn)} · ${escHtml(region)} · ${escHtml(reason)} (not applicable)</li>`,
    )
    .join("");
  let deniedRegions = 0;
  let unreadRegions = 0;
  for (const region of report.regions) {
    const statuses = coverageCells.flatMap(({ location, status }) =>
      location.scope === "regional" && location.region === region ? [status] : [],
    );
    if (statuses.includes("access-denied")) deniedRegions++;
    else if (!statuses.length || statuses.includes("not-looked-at")) unreadRegions++;
  }
  const readRegions = report.regions.length - deniedRegions - unreadRegions;
  const coverageSection = `<section><h2>Coverage</h2><p>${requested.size} of ${coverageSurfaces.length} surfaces in this build.</p>
<p>Account ${code(report.account)} · ${report.regions.length} regions asked · ${readRegions} read · ${deniedRegions} denied · ${unreadRegions} unread · excluded load balancers ${report.excluded.length} · ${coverage.denominator} applicable requested surfaces</p>
${unreadInputCount(coverage.surfaces.reduce((sum, surface) => sum + surface.unreadInputs, 0))}
<div class="scroll"><table><caption>${cloudFront ? "Read outcomes by location" : "Read outcomes by region"}</caption><thead><tr>
<th scope="col">${cloudFront ? "Location" : "Region"}</th><th scope="col">Read</th><th scope="col">Outcome</th><th scope="col">Detail</th></tr></thead><tbody>${cells}</tbody></table></div>
${exclusions ? `<h3>Excluded load balancers</h3><ul>${exclusions}</ul>` : ""}
<details><summary>${outside.length} surfaces not yet covered</summary><ul>${outside.map(({ surface }) => `<li>${escHtml(surface)}</li>`).join("")}</ul></details></section>`;
  const ordered = [...listeners].sort(
    (a, b) =>
      Number(b.finding.exposure === "internet-facing") - Number(a.finding.exposure === "internet-facing") ||
      a.finding.parent.resource.localeCompare(b.finding.parent.resource),
  );
  const rows = ordered
    .map((row) => {
      const { finding, policy } = row;
      const offer = finding.evidence.configured;
      const { choices, fallback, targetOnly } = row.classification.configured;
      const { best, weakest } = endClasses(choices);
      const exclusivity = targetOnly
        ? "yes"
        : choices.some(({ match }) => match !== "unknown" && match !== "target")
          ? "no"
          : "unknown";
      const provenance = offer?.documentation
        ? `<p>From the provider's published policy table, read ${escHtml(offer.documentation.dateRead)}. Not observed in a handshake.</p>`
        : "";
      const incomplete =
        offer?.documentation && !offer.complete
          ? "<p>The overall offer is incomplete. The protocol range can allow key exchanges outside the documented group list.</p>"
          : "";
      const offeredGroups = row.groups.length
        ? `Key establishment groups <ul>${row.groups
            .map((group, index) => {
              const result = choices[index];
              return `<li>${code(group)} · ${status(result?.match ?? "unknown")} · ${status(result?.construction ?? "unknown")}</li>`;
            })
            .join("")}</ul>`
        : "<p>Key establishment groups unknown</p>";
      const target = candidate(row)
        ? `${proposedPolicies(row).map(code).join(", ")}<p>In Defend, open Change a listener TLS policy and use this listener’s ARN and current policy. Check availability and test clients before requesting a plan. Clients that require TLS 1.2 or older, or lack a compatible group or cipher, may lose access. Check backend TLS compatibility as well.</p>`
        : configuredRemedy(row)
          ? "The proposed policy is configured. Check handshake evidence separately."
          : row.hybridPolicy
            ? "A documented hybrid policy is configured. Check handshake evidence separately."
            : row.policy === null
              ? "The policy could not be read back. This finding stays open."
              : "None yet";
      return `<tr data-finding-key="${escHtml(parentKey(finding.parent))}"><th scope="row" class="name">${escHtml(row.dnsName ?? finding.parent.resource)}
<p>${code(finding.parent.resource)} · Port ${row.port ?? "unknown"}</p></th>
<td>${finding.exposure === "private" ? "Internal" : status(finding.exposure ?? "unknown")}</td>
<td>${offer?.policyName ? code(offer.policyName) : "Policy unknown"}
<p>${escHtml(policy?.SslProtocols?.join(", ") || "Protocols unknown")}</p>
<details><summary>Ciphers</summary><p>${escHtml(policy?.Ciphers?.map(({ Name }) => Name).join(", ") || "Unknown")}</p></details>
${offeredGroups}${provenance}${incomplete}${row.documentedPolicyName ? `<p>Policy name listed by the provider on ${escHtml(row.documentedPolicyName.dateRead)}. Exact groups unknown.</p>` : ""}${row.surfaceId === NLB_SURFACE ? networkMutualTls(row.mutualAuthentication) : `<p>mTLS ${escHtml(row.mutualAuthentication?.Mode ?? "not reported")}</p>`}</td>
<td><p>Among documented groups, best ${status(best)} and weakest ${status(weakest)}.</p><p>Fallback ${status(fallback)}</p>
<p>Target only ${exclusivity}</p>${provenance ? "" : "<p>Not observed</p>"}</td>
<td>${row.certificateFindings.map(({ component }) => `<p>${code(component?.id ?? "Unknown")} · Algorithm unknown</p>`).join("") || (row.noCertificateReferences ? "Provider returned no certificate references" : "No references read")}
${row.certificatesComplete ? "" : "<p>Certificate listing incomplete</p>"}</td><td>${target}</td></tr>`;
    })
    .join("");
  const findings = `<section><h2>${multiSurface ? "Application HTTPS and Network TLS listeners" : "HTTPS listeners"}</h2>${
    rows
      ? `<div class="scroll"><table><caption>Configured listener findings</caption>
<thead><tr><th scope="col">Listener</th><th scope="col">Exposure</th><th scope="col">Configured offer</th>
<th scope="col">Key establishment</th><th scope="col">Certificate references</th><th scope="col">Remedy</th>
</tr></thead><tbody>${rows}</tbody></table></div>`
      : `<p>${multiSurface ? "No Application HTTPS or Network TLS listener findings. See the read outcomes above." : "No unmanaged HTTPS listeners returned findings. See the read outcomes above."}</p>`
  }</section>`;
  const passthrough = report.passthrough.length
    ? `<section><h2>Network listeners that pass traffic through</h2><ul>${report.passthrough
        .map(
          (row) =>
            `<li>${code(row.listener)} · ${escHtml(row.protocol ?? "unknown")} · Port ${row.port ?? "unknown"} · TLS not terminated here. Change the policy at the terminator and test through this listener.</li>`,
        )
        .join("")}</ul></section>`
    : "";
  const classicSection = classic.length
    ? `<section><h2>Classic HTTPS and SSL listeners</h2><div class="scroll"><table>
<caption>Classic listener policy configuration</caption><thead><tr><th scope="col">Listener</th>
<th scope="col">Exposure</th><th scope="col">Configured policy</th><th scope="col">Certificate reference</th>
<th scope="col">Key establishment and remedy</th></tr></thead><tbody>${classic
        .map(
          (row) =>
            `<tr><th scope="row">${code(row.loadBalancer)} · ${escHtml(row.region)} · ${escHtml(row.protocol)} · Port ${row.port}</th>
<td>${status(row.scheme ?? "unknown")}</td><td>${row.policyNames.map(code).join(", ") || "Policy unknown"}
<p>Protocols ${row.offer.protocols === "unknown" ? "unknown" : row.offer.protocols.map(code).join(", ")}</p>
<p>Ciphers ${row.offer.ciphers === "unknown" ? "unknown" : row.offer.ciphers.map(code).join(", ")}</p>
${row.offer.serverDefinedCipherOrder === null ? "" : `<p>Server-defined cipher order ${code(String(row.offer.serverDefinedCipherOrder))}</p>`}
${row.offer.reason ? `<p>${escHtml(row.offer.reason)}</p>` : ""}
${row.offer.references.length ? `<p>Predefined policy reference ${row.offer.references.map((ref) => (ref === null ? "Not returned" : code(ref))).join(", ")}</p>` : ""}
${row.offer.unrecognisedProtocolAttributes.length ? `<p>Unrecognised protocol attributes ${row.offer.unrecognisedProtocolAttributes.map(code).join(", ")}</p>` : ""}
${row.policies
  .map(
    (policy) =>
      `<details><summary>${code(policy.name)} attributes</summary><dl>${policy.attributes
        .map(
          (attribute) =>
            `<dt>${code(attribute.AttributeName)}</dt><dd>${code(attribute.AttributeValue ?? "unknown")}</dd>`,
        )
        .join("")}</dl></details>`,
  )
  .join("")}
</td><td>${row.certificateReference ? `${code(row.certificateReference)} · Algorithm unknown` : "No reference read"}</td>
<td>Exact groups unknown. Handshake not observed. Consider migrating to a listener with a published post-quantum policy.</td></tr>`,
        )
        .join("")}</tbody></table></div></section>`
    : "";
  return localReportDocument(
    TITLE,
    `${heading}<main><dl class="ratios">${counters}</dl>${coverageSection}${findings}${passthrough}${classicSection}${cloudFront ? renderCloudFrontSections(cloudFront) : ""}${apiEndpoints ? renderApiEndpointSections(apiEndpoints) : ""}${renderPostQuantumRemedies()}</main>`,
    `<footer>Evidence timestamp <time datetime="${escHtml(report.timestamp)}">${escHtml(report.timestamp)}</time></footer>`,
  );
}
