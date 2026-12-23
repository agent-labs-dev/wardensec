import type { CloudFrontPostQuantumReport } from "../run/pq-cloudfront.js";
import { escHtml } from "./html-escape.js";

const code = (value: string) => `<code>${escHtml(value)}</code>`;
const list = (values: readonly string[]) => values.map(code).join(", ");

export function renderCloudFrontSections(report: CloudFrontPostQuantumReport): string {
  const viewers = report.cloudFrontViewers.map((row) => {
    const serviceGroups = row.serviceGroupEvidence;
    const state = (value: boolean | null, yes: string, no: string) => (value === null ? "Unknown" : value ? yes : no);
    return `<tr><th scope="row">${code(row.id)} · ${code(row.domain)}</th>
<td>${code(row.status)}${row.mode ? ` · ${code(row.mode)}` : ""}
<p>${escHtml(state(row.enabled, "Enabled", "Disabled"))} · ${escHtml(state(row.staging, "Staging", "Non-staging"))} · ${escHtml(row.configurationScope)}</p>
${row.continuousDeploymentPolicyId ? `<p>Continuous deployment policy ${code(row.continuousDeploymentPolicyId)}</p>` : ""}
<p>Aliases ${list(row.aliases) || "None returned"}</p></td>
<td>${escHtml(row.certificateSource)}${row.certificateReference ? ` · ${code(row.certificateReference)}` : ""}
${row.sslSupportMethod ? `<p>SSL support method ${code(row.sslSupportMethod)}</p>` : ""}
<p>Leaf and chain algorithms unknown</p></td>
<td>${row.policy ? code(row.policy) : row.returnedPolicy ? `Returned policy ${code(row.returnedPolicy)} · Effective policy unknown` : "Effective policy unknown"}
${row.certificateSource === "provider default" && row.policy ? "<p>Provider-fixed policy</p>" : ""}
<p>Minimum protocol ${row.minimumProtocol ? code(row.minimumProtocol) : "unknown"}</p>
<p>Supported protocols ${list(row.protocols) || "unknown"}</p></td>
<td><p>${escHtml(row.viewerLimitation)}</p>
${
  serviceGroups
    ? `<p>Groups offered by the service under TLS 1.3 · ${list(serviceGroups.groups)}</p>
<p>Published documentation read ${escHtml(serviceGroups.documentation.dateRead)}</p>`
    : ""
}
<p>Handshake not observed</p></td></tr>`;
  });
  const origins = report.cloudFrontOrigins.map((row) => {
    const routes = row.routes.map(
      ({ path, target, viewerProtocolPolicy }) =>
        `${path === null ? "Default" : code(path)} → ${code(target)} · ${viewerProtocolPolicy ? code(viewerProtocolPolicy) : "viewer policy unknown"}`,
    );
    return `<tr><th scope="row">${code(row.distributionId)} · ${code(row.id)} · ${code(row.domain)}</th>
<td>${escHtml(row.kind)}${row.vpcOriginId ? ` · ${code(row.vpcOriginId)}` : ""}
${row.endpointArn ? `<p>${code(row.endpointArn)}</p>` : ""}
<p>${escHtml(row.configurationScope)}</p>
${row.accessControlId ? `<p>Origin access control ${code(row.accessControlId)} · ${row.signingBehavior ? code(row.signingBehavior) : "Signing behavior unknown"}</p>` : ""}</td>
<td>${routes.join("<br>") || "No declared route"}${row.groups.length ? `<p>Groups ${list(row.groups)}</p>` : ""}</td>
<td>${row.policy ? code(row.policy) : "Policy unknown"}
<p>Configured SSL/TLS protocols ${list(row.protocols) || "not returned"}</p></td>
<td>Transport ${escHtml(row.transport)}<p>Exact key exchange groups unknown</p><p>Handshake not observed</p></td></tr>`;
  });
  const viewerSection = viewers.length
    ? `<section><h2>CloudFront viewer legs</h2><div class="scroll"><table>
<caption>Viewer policy and certificate configuration</caption><thead><tr>
<th scope="col">Distribution</th><th scope="col">Status and aliases</th><th scope="col">Certificate source</th>
<th scope="col">Security policy</th><th scope="col">Key establishment</th>
</tr></thead><tbody>${viewers.join("")}</tbody></table></div></section>`
    : "";
  const originSection = origins.length
    ? `<section><h2>CloudFront origin legs</h2><div class="scroll"><table>
<caption>Origin transport and declared routes</caption><thead><tr>
<th scope="col">Distribution and origin</th><th scope="col">Origin type</th><th scope="col">Declared routes</th>
<th scope="col">Origin policy</th><th scope="col">Key establishment</th>
</tr></thead><tbody>${origins.join("")}</tbody></table></div></section>`
    : "";
  const tenants = report.cloudFrontTenants.map(
    (row) =>
      `<tr><th scope="row">${code(row.id)}</th><td>${code(row.distributionId)}</td>
<td>${row.connectionGroupId ? code(row.connectionGroupId) : "Unknown"}${row.connectionGroup?.RoutingEndpoint ? ` · ${code(row.connectionGroup.RoutingEndpoint)}` : ""}</td>
<td>${row.status ? code(row.status) : "Unknown"} · ${row.enabled === null ? "Enablement unknown" : row.enabled ? "Enabled" : "Disabled"}
<p>Domains ${list(row.domains.map(({ Domain }) => Domain)) || "None returned"}</p></td>
<td>${row.certificateOverride ? code(row.certificateOverride) : "No override returned"}<p>Effective TLS unknown</p></td></tr>`,
  );
  const tenantSection = tenants.length
    ? `<section><h2>CloudFront distribution tenants</h2><div class="scroll"><table>
<caption>Tenant bindings and TLS evidence</caption><thead><tr><th scope="col">Tenant</th>
<th scope="col">Distribution template</th><th scope="col">Connection group</th><th scope="col">Status and domains</th>
<th scope="col">Certificate override</th></tr></thead><tbody>${tenants.join("")}</tbody></table></div></section>`
    : "";
  return viewerSection + originSection + tenantSection;
}
