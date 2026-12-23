import type { ApiEndpointPostQuantumReport } from "../run/pq-api-endpoints.js";
import { escHtml } from "./html-escape.js";

const code = (value: string) => `<code>${escHtml(value)}</code>`;
const list = (values: readonly string[]) => values.map(code).join(", ");
const KIND = { REST: "REST", HTTP: "HTTP", WEBSOCKET: "WebSocket", unknown: "Unknown type" } as const;

type Report = Pick<
  ApiEndpointPostQuantumReport,
  "apiDefaultEndpoints" | "apiCustomDomains" | "appSyncDomains" | "appSyncEndpoints"
>;
type Remedy = NonNullable<ApiEndpointPostQuantumReport["apiDefaultEndpoints"][number]["remedy"]>;

function remedy(value: Remedy | null): string {
  if (!value) return "Not applicable";
  const notes = value.notes.map((note) => `<p>${escHtml(note)}</p>`).join("");
  return value.kind === "guided" ? `Guided change to ${list(value.policies)}${notes}` : `None yet${notes}`;
}

function offer(row: {
  readonly protocols: readonly string[];
  readonly ciphers: Readonly<Partial<Record<string, readonly string[]>>>;
  readonly hybridKeyExchangeDocumented: boolean;
  readonly limitation: string;
}): string {
  const ciphers = Object.entries(row.ciphers)
    .map(([group, names]) => `<dt>${escHtml(group)}</dt><dd>${list(names ?? [])}</dd>`)
    .join("");
  return `<p>Protocols ${list(row.protocols) || "unknown"}</p>${ciphers ? `<details><summary>Ciphers</summary><dl>${ciphers}</dl></details>` : ""}
${row.hybridKeyExchangeDocumented ? "<p>The provider describes this policy with hybrid key exchange</p>" : ""}
<p>${escHtml(row.limitation)}</p><p>Handshake not observed</p>`;
}

function exposure(value: string | undefined): string {
  return value === "private" ? "Private" : value === "internet-facing" ? "Internet facing" : "Unknown";
}

export function apiEndpointCertificateReferences(report: Report): number {
  return (
    report.apiCustomDomains.filter(({ certificate }) => certificate).length +
    report.appSyncDomains.filter(({ certificate }) => certificate).length
  );
}

export function renderApiEndpointSections(report: Report): string {
  const defaults = report.apiDefaultEndpoints.map((row) => {
    const stages =
      row.stages === null
        ? row.kind === "REST" && row.state !== "disabled"
          ? "<p>Stages not read</p>"
          : ""
        : `<p>Stages ${row.stages.map(({ name, deploymentId }) => `${code(name)} · deployment ${deploymentId ? code(deploymentId) : "not returned"}`).join(", ") || "none deployed"}</p>`;
    const policy =
      row.policySource === "provider-fixed"
        ? `${code(row.finding?.evidence.configured?.policyName ?? "unknown")}<p>Fixed by the provider, from its published documentation</p>`
        : row.returnedPolicy
          ? `${code(row.returnedPolicy)}<p>Configured on the API · ${escHtml(row.configurationScope)}</p>${row.endpointAccessMode ? `<p>Endpoint access mode ${code(row.endpointAccessMode)}</p>` : ""}`
          : "Policy not returned";
    return `<tr><th scope="row">${code(row.id)} · ${escHtml(KIND[row.kind])} · ${escHtml(row.region)}${row.endpoint ? `<p>${code(row.endpoint)}</p>` : ""}</th>
<td>${row.endpointType ? code(row.endpointType) : "Endpoint type unknown"} · ${escHtml(row.state)}<p>${exposure(row.finding?.exposure)}</p>${stages}</td>
<td>${row.state === "disabled" ? "No default endpoint" : policy}</td>
<td>${row.state === "disabled" ? escHtml(row.limitation) : offer(row)}</td><td>${remedy(row.remedy)}</td></tr>`;
  });
  const domains = report.apiCustomDomains.map((row) => {
    const apis = row.apis.map(
      ({ apiId, kind, stage, path, via }) =>
        `<li>${code(apiId)} · ${escHtml(KIND[kind])} · stage ${stage ? code(stage) : "not returned"} · path ${path ? code(path) : "root"} · ${escHtml(via.join(" and "))}</li>`,
    );
    const policies =
      row.restPolicy !== null && row.v2Policy !== null && row.restPolicy !== row.v2Policy
        ? `<p>Returned ${code(row.restPolicy)} and ${code(row.v2Policy)} · Effective policy unknown</p>`
        : row.policy
          ? code(row.policy)
          : "Policy not returned";
    return `<tr><th scope="row">${code(row.domainName)}${row.domainNameId ? ` · ${code(row.domainNameId)}` : ""} · ${escHtml(row.region)}
<p>${code(row.endpointType)}${row.host ? ` · ${code(row.host)}` : ""}</p></th>
<td>${exposure(row.finding.exposure)}<p>Listed by the ${escHtml(row.listedBy.join(" and the "))}</p>
<p>${escHtml(row.configurationScope)}</p>${row.routingMode ? `<p>Routing mode ${code(row.routingMode)}</p>` : ""}</td>
<td>${apis.length ? `<ul>${apis.join("")}</ul>` : "No mapped API returned"}${row.mappingsComplete ? "" : "<p>Mappings incomplete</p>"}</td>
<td>${policies}${row.endpointAccessMode ? `<p>Endpoint access mode ${code(row.endpointAccessMode)}</p>` : ""}
<p>Certificate ${row.certificate ? `${code(row.certificate)} · Algorithm unknown` : "reference not returned"}</p>
<p>Mutual TLS ${row.mutualTls ? `${row.mutualTls.truststoreUri ? code(row.mutualTls.truststoreUri) : "trust store not returned"}${row.mutualTls.truststoreVersion ? ` · version ${code(row.mutualTls.truststoreVersion)}` : ""} · ${row.mutualTls.warnings} trust store warnings · Trust store contents not read` : "not configured"}</p></td>
<td>${offer(row)}</td><td>${remedy(row.remedy)}</td></tr>`;
  });
  const appSync = [
    ...report.appSyncDomains.map(
      (
        row,
      ) => `<tr><th scope="row">${code(row.domainName)} · ${escHtml(row.region)}${row.appsyncDomainName ? `<p>${code(row.appsyncDomainName)}</p>` : ""}</th>
<td>Custom domain<p>${exposure(row.finding.exposure)}</p></td>
<td>${typeof row.association === "string" ? (row.association === "none" ? "No API associated" : "Association not read") : `${code(row.association.apiId)} · ${escHtml(row.association.kind === "not listed" ? "not in the API listings" : `${row.association.kind === "graphql" ? "GraphQL" : "Event"} API`)} · ${row.association.status ? code(row.association.status) : "status not returned"}`}</td>
<td>Certificate ${row.certificate ? `${code(row.certificate)} · Algorithm unknown` : "reference not returned"}</td>
<td><p>${escHtml(row.limitation)}</p><p>Handshake not observed</p></td><td>${remedy(row.remedy)}</td></tr>`,
    ),
    ...report.appSyncEndpoints.map(
      (row) => `<tr><th scope="row">${code(row.id)} · ${escHtml(row.region)}</th>
<td>${row.kind === "graphql" ? `GraphQL API${row.apiType ? ` · ${code(row.apiType)}` : ""}` : "Event API"}<p>${exposure(row.finding.exposure)}${row.visibility ? ` · visibility ${code(row.visibility)}` : ""}</p></td>
<td>${row.endpoints.map(([name, value]) => `<p>${code(name)} ${code(value)}</p>`).join("") || "No endpoint returned"}</td>
<td>Provider-managed certificate</td>
<td><p>${escHtml(row.limitation)}</p><p>Handshake not observed</p></td><td>None yet<p>${escHtml(row.limitation)}</p></td></tr>`,
    ),
  ];
  const table = (title: string, caption: string, heads: readonly string[], rows: readonly string[]) =>
    rows.length
      ? `<section><h2>${title}</h2><div class="scroll"><table><caption>${caption}</caption><thead><tr>${heads
          .map((head) => `<th scope="col">${head}</th>`)
          .join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div></section>`
      : "";
  return (
    table(
      "API Gateway default endpoints",
      "Default endpoint security policies",
      ["API", "Endpoint", "Security policy", "Key establishment", "Remedy"],
      defaults,
    ) +
    table(
      "API Gateway custom domains",
      "Custom domain policies and the APIs behind them",
      [
        "Domain",
        "Exposure and status",
        "APIs behind it",
        "Security policy and certificates",
        "Key establishment",
        "Remedy",
      ],
      domains,
    ) +
    table(
      "AppSync endpoints",
      "AppSync custom domains and default endpoints",
      ["Endpoint", "Kind and exposure", "Association or endpoints", "Certificate", "Key establishment", "Remedy"],
      appSync,
    )
  );
}
