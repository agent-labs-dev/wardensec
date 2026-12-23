import { MARK } from "../console/brand-geometry.js";
import { calloutBox, pageShellHeader } from "../console/components.js";
import { escHtml, TAG_CLOSE, TAG_OPEN, untrustedHtml } from "../render/escape.js";
import type { AttemptRecord, Denial, Observation, Receipt } from "./contract.js";
import type { OpenSnapshot } from "./files.js";
import { receiptKey } from "./receipts.js";

const outcomes: Record<Receipt["outcome"] | AttemptRecord["outcome"], string> = {
  complete: "Completed",
  absent: "Resource absent",
  partial: "Partial",
  cap: "Read limit reached",
  refused: "Read refused",
  denied: "Denied",
  throttled: "Throttled",
  expired: "Sign-in expired",
  timeout: "Timed out",
  unavailable: "Service unavailable",
  protocol: "Unexpected response",
};

const refusals: Record<Denial, string> = {
  release: "Release check failed",
  phase: "Read refused at this step",
  operation: "Operation outside the read list",
  scope: "Outside the confirmed account or Region",
  input: "Read input was invalid",
  handle: "Required input was unavailable",
  budget: "Read limit reached",
};

const reasonLabels = new Map([
  ...Object.entries(outcomes),
  ...Object.entries(refusals).map(([reason, label]) => [`refused: ${reason}`, label] as const),
]);

function reasonWords(reason: string): string {
  return reason
    .split(", ")
    .map((part) => reasonLabels.get(part) ?? part)
    .join(", ");
}

export const reopenWords = "Use the one-time link in your terminal. If it expired, run warden try again.";

// Keep the console palette and type stacks local. The viewer loads no fonts or assets.
const css = `
:root {
  color-scheme:dark;
  --bg:#0A0E14; --panel:#111722; --raised:#18202E; --rule:#273143;
  --ink:#ECE8DF; --muted:#A4AAB6; --hover:#FFFFFF; --warn:#F0904A;
  --sans:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --mono:"IBM Plex Mono",ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  font:15px/1.45 var(--sans); letter-spacing:-.011em;
  background:var(--bg); color:var(--ink); font-variant-numeric:tabular-nums;
}
* { box-sizing:border-box }
body,h1,h2,h3,p,dl,dd,ul { margin:0 }
main { max-width:1168px; margin:auto; padding:0 clamp(16px,4vw,40px) 40px; overflow-wrap:anywhere }
h1,h2,h3,strong,b,button,summary { font-weight:600 }
h1,h2,h3 { line-height:1.3 }
h1 { font-size:28px; letter-spacing:-.02em }
h2 { font-size:20px; margin:24px 0 12px }
h3 { font-size:15px }
header,.brand,.row,.scope { display:flex; align-items:center; gap:8px 16px; flex-wrap:wrap }
header,.row { justify-content:space-between }
header { padding:16px 0; border-bottom:1px solid var(--rule); margin-bottom:24px }
.brand { gap:10px; font-size:20px; font-weight:600; letter-spacing:-.03em }
.brand small { border-left:1px solid var(--rule); padding-left:16px; margin-left:6px; letter-spacing:0; font-weight:400 }
small,.sub,.scope,.limits,.counts,.saved,article p,td,th,summary { color:var(--muted); font-size:13px }
.sub { margin-top:8px }
.scope { margin:8px 0 12px }
.scope b,code,time { color:var(--ink) }
.scope b,code { font:13px/1.45 var(--mono) }
.scope b { margin-left:4px }
button { cursor:pointer; background:var(--ink); color:var(--bg); border:0; border-radius:6px;
  font:600 13px/1.3 var(--sans); padding:10px 16px }
button code { color:inherit; font-weight:600 }
button:hover { background:var(--hover) }
button:disabled { cursor:wait }
a,summary { color:var(--ink) }
:focus-visible { outline:2px solid var(--ink); outline-offset:3px }
.metrics,.results,table { border:1px solid var(--rule); background:var(--panel); border-radius:6px }
.metrics { display:grid; grid-template-columns:repeat(5,1fr); margin-top:20px; color:var(--muted); font-size:13px }
.metrics div { padding:12px clamp(12px,1.5vw,20px) }
.metrics div+div { border-left:1px solid var(--rule) }
.metrics strong { display:block; color:var(--ink); font-size:28px; line-height:1.3; margin-top:4px }
.metrics strong.review,.review,.badge[data-status=partial],.badge[data-status=gap] { color:var(--warn) }
.warn { margin-top:12px; padding:12px 16px; border-left:3px solid var(--warn);
  background:color-mix(in srgb,var(--warn) 8%,var(--panel)) }
.limits { margin-top:12px }
.limits h2,.limits p { display:inline; font-size:inherit }
.limits h2 { margin-right:8px; color:var(--ink) }
article { padding:12px 16px }
article+article,article+details,details article,li { border-top:1px solid var(--rule) }
.check { display:grid; grid-template-columns:minmax(0,1fr) 40% 108px; gap:12px; align-items:center }
article p { margin-top:4px }
.check .badge { grid-column:3; justify-self:end }
.badge { font-size:13px; display:inline-flex; align-items:center; gap:6px; color:var(--muted) }
.badge[data-status=complete] { color:var(--ink) }
.badge[data-status=complete]::before { content:"✓" / "" }
.counts { display:grid; grid-template-columns:repeat(4,1fr); gap:8px }
ul { list-style:none; padding:0 }
li { margin-top:8px; padding-top:8px; font-size:13px; color:var(--muted) }
li strong { display:block; margin-top:6px; font-size:15px; color:var(--ink) }
.estate-name { background:var(--raised); padding:2px 4px; border-radius:4px; box-decoration-break:clone }
summary { cursor:pointer }
summary::marker { color:var(--muted) }
summary:hover { color:var(--hover) }
.results summary { padding:12px 16px; color:var(--muted) }
.results summary:hover { background:var(--raised); color:var(--ink) }
.saved h2 { color:var(--ink) }
.saved dl { display:grid; grid-template-columns:auto 1fr; gap:8px 20px; margin:12px 0 }
dd,th[scope] { color:var(--ink) }
table { table-layout:fixed; border-spacing:0; width:100% }
th,td { text-align:left; vertical-align:top; padding:10px 16px }
th { font-weight:400; width:52% }
tbody th,td { border-top:1px solid var(--rule) }
td details[open] summary { margin-bottom:8px }
@media(max-width:900px) {
  .check { grid-template-columns:1fr auto; gap:4px 8px; align-items:baseline }
  .check .badge { grid-column:2; grid-row:1 }
  .counts { grid-column:1/-1; display:flex; flex-wrap:wrap; gap:4px 12px }
}
@media(max-width:640px) {
  header { margin-bottom:16px; padding:12px 0; gap:8px }
  .brand small { display:none }
  button { padding:12px; min-height:44px }
  h1 { font-size:24px }
  h2 { margin:20px 0 8px }
  .scope { gap:4px 12px }
  .metrics { grid-template-columns:1.1fr .85fr .85fr 1.2fr; margin-top:16px }
  .metrics div { padding:8px; text-align:center }
  .metrics div:first-child { grid-column:1/-1; display:flex; align-items:center; justify-content:space-between;
    padding:8px 12px; border-bottom:1px solid var(--rule) }
  .metrics div:nth-child(2) { border-left:0 }
  .metrics strong { font-size:20px; margin:0 }
  .metrics div+div { display:flex; flex-direction:column; justify-content:space-between; padding:8px 2px }
  .metrics div+div strong { margin-top:4px }
  .saved code { display:inline-block }
  article,.results summary,th,td { padding:12px }
  .saved dl { grid-template-columns:1fr; gap:4px }
  dd+dt { margin-top:8px }
  th { width:46% }
}
`;

function page(nonce: string, title: string, body: string, script = "", action = ""): string {
  const header = `<header><div class="brand"><svg viewBox="0 0 64 64" width="28" height="28" aria-hidden="true">
    <path fill="currentColor" fill-rule="evenodd" d="${MARK.mono}"/></svg>Warden<small>Local trial report</small></div>${action}</header>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escHtml(title)}</title><style nonce="${nonce}">${css}</style></head><body><main>${header}${body}</main>${script}</body></html>`;
}

export function launchPage(nonce: string): string {
  const script = `<script nonce="${nonce}">
    const token = window.location.hash.slice(1);
    window.history.replaceState(null, "", window.location.pathname);
    const unavailable = () => { document.getElementById("link-error").hidden = false; };
    if (!token) unavailable();
    else fetch("exchange", {
      method: "POST", body: token, credentials: "same-origin", redirect: "error"
    }).then(response => {
      if (response.status === 204) window.location.replace("coverage");
      else unavailable();
    }).catch(unavailable);
  </script>`;
  return page(
    nonce,
    "Warden local snapshot",
    pageShellHeader("Warden local snapshot", { subtitle: reopenWords }) +
      '<p class="warn" id="link-error" role="alert" hidden>This one-time link could not be opened. It may have expired or already been used. Return to the open tab or <a href="coverage">reopen the snapshot in this browser</a>. If the viewer has closed, run <code>warden try</code> again in your terminal.</p>',
    script,
  );
}

export function viewerRefusalPage(nonce: string, addressMismatch = false): string {
  return page(
    nonce,
    "Snapshot unavailable",
    pageShellHeader("Snapshot unavailable") +
      calloutBox(
        escHtml(
          addressMismatch
            ? "The viewer address does not match. Open the original 127.0.0.1 link. For SSH forwarding, use the same local and remote port shown in the terminal."
            : reopenWords,
        ),
        "warn",
      ),
  );
}

type Check = OpenSnapshot["report"]["checks"][number];

const checkWords: Record<Check["status"], string> = {
  complete: "Completed",
  partial: "Partial",
  gap: "Gap",
  "not-applicable": "Not applicable",
  "out-of-scope": "Outside scope",
};

const titles = new Map([
  ["sts.identity", "AWS Account Identity"],
  ["sts.mfa", "Multi-factor Authentication"],
  ["pq.elbv2.load-balancers", "Application & Network Load Balancers (ELBv2)"],
  ["pq.elbv2.listeners", "ALB & NLB Listeners"],
  ["pq.elbv2.tag-keys", "Load Balancer Tags"],
  ["pq.elbv2.ssl-policies", "TLS Policies"],
  ["pq.elbv2.certificates", "TLS Certificates"],
  ["pq.classic.load-balancers", "Classic Load Balancers"],
  ["pq.classic.policies", "Classic Load Balancer Policies"],
  ["pq.cloudfront.distributions", "CloudFront Distributions"],
  ["pq.cloudfront.tenants", "CloudFront Distribution Tenants"],
  ["pq.cloudfront.groups", "CloudFront Connection Groups"],
  ["pq.cloudfront.distribution", "CloudFront Distribution Settings"],
  ["pq.cloudfront.origin-access-control", "CloudFront Origin Access Controls"],
  ["pq.cloudfront.vpc-origin", "CloudFront VPC Origins"],
]);

const advice: Record<Observation["detailKind"], string> = {
  review: "Review the listener policy — the published groups do not advertise post-quantum hybrid ML-KEM.",
  hybrid: "Post-quantum hybrid ready — the published groups include ML-KEM.",
  network: "Hybrid policy configured. Exact groups unknown.",
  unknown: "Key exchange groups unknown. Check the listener policy.",
  plainListener: "Plain HTTP listener — unencrypted. Check the redirect or TLS configuration.",
  classic: "Classic listener. Hybrid key exchange is unverified.",
  viewerTls: "The published viewer policy includes TLS 1.3.",
  viewerUnknown: "Viewer key exchange unknown.",
  plainViewer: "CloudFront viewer allows HTTP (allow-all). Review the viewer protocol policy.",
};

function observation(item: Observation): string {
  // The code chip marks the boundary here. Remove only the renderer's delimiters,
  // after it has escaped the value, marked controls, withheld links and isolated direction.
  const label = (name: string) =>
    untrustedHtml(name, { max: 2048 }).replace(`>${TAG_OPEN}`, ">").replace(`${TAG_CLOSE}</code>`, "</code>");
  return `<li>${label(item.subject)}${item.protocol ? ` · ${label(item.protocol)}` : ""}
    ${item.port == null ? "" : ` · port ${item.port}`}${item.policy ? ` · Policy ${label(item.policy)}` : ""}
    <strong class="${item.attention}">${advice[item.detailKind]}</strong></li>`;
}

const utc = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  timeZone: "UTC",
});

function reportTime(value: string | number): string {
  const date = new Date(value);
  const iso = date.toISOString();
  return `<time datetime="${iso}" title="${iso}">${utc.format(date)} UTC</time>`;
}

function receiptTable(report: OpenSnapshot["report"]): string {
  const attempts = new Map<string, { pages: number; details: string[] }>();
  const refused = new Map<string, string[]>();
  for (const row of report.attempts) {
    const key = receiptKey(row.operation, row.scope);
    const current = attempts.get(key) ?? { pages: 0, details: [] };
    if (row.page !== null) current.pages++;
    current.details.push(`${row.page === null ? "Attempt" : `Page ${row.page}`}: ${outcomes[row.outcome]}`);
    attempts.set(key, current);
  }
  for (const row of report.localRefusals) {
    const key = receiptKey(row.operation, row.scope);
    const current = refused.get(key) ?? [];
    current.push(refusals[row.reason]);
    refused.set(key, current);
  }
  return `<table><thead><tr><th>Operation</th><th>Outcome and attempts</th></tr></thead><tbody>${report.receipts
    .map((row) => {
      const key = receiptKey(row.operation, row.scope);
      const read = attempts.get(key);
      const entries = [...(read?.details ?? []), ...(refused.get(key) ?? [])];
      return `<tr><th scope="row" title="${escHtml(row.operation)}">${escHtml(titles.get(row.operation) ?? "Inventory check")}</th>
      <td><details><summary>${outcomes[row.outcome]} · ${row.attempted} ${row.attempted === 1 ? "attempt" : "attempts"}</summary>
      Page attempts ${read?.pages ?? 0} · Pages completed ${row.pages}
      <ul>${entries.map((line) => `<li>${escHtml(line)}</li>`).join("")}</ul></details></td></tr>`;
    })
    .join("")}</tbody></table>`;
}

function priority(row: Check): number {
  if (row.items?.some((item) => item.attention === "review")) return 0;
  if (row.status === "gap" || row.status === "partial") return 1;
  return row.items?.length ? 2 : 3;
}

function checkRow(row: Check): string {
  const reason = row.status === "partial" ? row.gap : "reason" in row ? row.reason : undefined;
  const c = row.counts;
  const items = [...(row.items ?? [])].sort(
    (a, b) => Number(b.attention === "review") - Number(a.attention === "review"),
  );
  return `<article><div class="check"><div><h3>${escHtml(titles.get(row.id) ?? "Inventory check")}</h3>
    ${"fact" in row && typeof row.fact === "string" ? `<p>${escHtml(row.fact)}</p>` : ""}
    ${reason ? `<p>${escHtml(reasonWords(reason))}</p>` : ""}</div>
    ${c ? `<div class="counts"><span>Listed ${c.listed}</span><span>Examined ${c.examined}</span><span>Skipped ${c.skipped}</span><span>Denied ${c.denied}</span></div>` : ""}
    <span class="badge" data-status="${escHtml(row.status)}">${checkWords[row.status]}</span></div>
    ${items.length ? `<ul>${items.map(observation).join("")}</ul>` : ""}</article>`;
}

function checkResults(checks: readonly Check[]): string {
  if (!checks.length) return "<p>No checks were recorded.</p>";
  const visible: Check[] = [];
  const empty: Check[] = [];
  for (const row of checks) {
    // Never tuck an observation or a recorded read behind an applicability label.
    if (row.status === "not-applicable" && !row.items?.length && !Object.values(row.counts ?? {}).some(Boolean))
      empty.push(row);
    else visible.push(row);
  }
  const summary = `${empty.length} ${empty.length === 1 ? "check" : "checks"} not applicable to this account`;
  return `<div class="results">${visible
    .sort((a, b) => priority(a) - priority(b))
    .map(checkRow)
    .join("")}
    ${empty.length ? `<details><summary>${summary}</summary>${empty.map(checkRow).join("")}</details>` : ""}</div>`;
}

export function coveragePage(nonce: string, snapshot: OpenSnapshot): string {
  const { report } = snapshot;
  const { account, region, partition } = report.scope;
  const count = (status: Check["status"]) => report.checks.filter((row) => row.status === status).length;
  const reviews = report.checks.reduce(
    (sum, row) => sum + (row.items?.filter((item) => item.attention === "review").length ?? 0),
    0,
  );
  const assessed =
    report.checks.some((row) => (row.status === "complete" || row.status === "partial") && row.items !== undefined) &&
    report.receipts.some((row) => row.operation !== "sts.identity" && row.completed > 0);
  const partialCount = count("partial");
  const gaps = count("gap");
  const partial =
    gaps + partialCount > 0 ||
    report.localRefusals.length > 0 ||
    report.receipts.some((row) => row.outcome !== "complete");
  const metric = (label: string, value: number | string, warn = false) =>
    `<div>${label}<strong${warn ? ' class="review"' : ""}>${value}</strong></div>`;
  const strip = `<section aria-label="What needs attention"><div class="metrics">
    ${metric("Needs attention", reviews || assessed ? reviews : "Unknown", reviews > 0)}
    ${metric("Completed", count("complete"))}${metric("Partial", partialCount, partialCount > 0)}
    ${metric("Gaps", gaps, gaps > 0)}${metric("Not applicable", count("not-applicable"))}</div>
    ${partial ? '<p class="warn"><strong>Partial coverage.</strong> Some reads failed or reached a limit. Attention counts cover only examined resources.</p>' : ""}
    </section>`;
  const isolation =
    snapshot.isolation === undefined
      ? ""
      : `<span class="badge">Container isolation · ${
          {
            default: "Default engine user namespace",
            rootless: "Rootless engine",
            remapped: "Remapped engine user namespace",
          }[snapshot.isolation]
        }</span>`;
  const title = report.command === "try" ? "TLS and post-quantum checks" : "Post-quantum readiness";
  const action = `<div id="action" role="status"><button type="button">Finish &amp; show <code>warden setup</code></button></div>`;
  const header = `<div class="row"><h1>${title}</h1><small>Captured ${reportTime(report.observedAt)}</small></div>
    <div class="scope"><span>Account <b>${escHtml(account)}</b></span><span>Region <b>${escHtml(region)}</b></span>
    <span>Partition <b>${escHtml(partition)}</b></span>${isolation}</div>
    <p>This report covers TLS and post-quantum settings on load balancers and CloudFront in this account and Region. Warden made no AWS writes.</p>`;
  const saved = `<section class="saved"><h2>Local snapshot</h2><dl>
    <dt>What was saved</dt><dd>Scope, release and manifest digests, read receipts and check records.</dd>
    <dt>Retention</dt><dd>${snapshot.retained ? "Removed on the next run after expiry or by manual removal" : "Removed when the viewer closes"}</dd>
    <dt>Expires</dt><dd>${reportTime(snapshot.expiresAt)}</dd>
    <dt>Remove</dt><dd>Click Finish or press Enter in your terminal, then run <code>warden try --clear</code>.</dd></dl>
    <p>No findings or inventory are sent to us. These checks describe configuration. No handshake was observed.</p></section>`;
  const coverage = `<section><h2>Coverage</h2>${report.receipts.length ? receiptTable(report) : "<p>No operation receipts were recorded.</p>"}</section>`;
  const omissions =
    '<section class="limits"><h2>Outside this snapshot</h2><p>Other accounts and Regions, API Gateway, AppSync, Kubernetes, event history, bucket and database settings, vulnerabilities, and continuous protection.</p></section>';
  const script = `<script nonce="${nonce}">
    const button = document.querySelector("button");
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const result = await fetch("finish", { method: "POST", credentials: "same-origin", redirect: "error" });
        if (!result.ok) throw Error();
        document.getElementById("action").textContent = "Viewer closed. Return to your terminal for the warden setup command.";
      } catch {
        document.getElementById("action").textContent = "Check your terminal. If the viewer is still open, press Enter there.";
      }
    });
  </script>`;
  return page(
    nonce,
    `${title} · Warden`,
    // Keep the limits visible before results so a short list cannot be mistaken for a clean account.
    `${header}${strip}${omissions}<section><h2>What Warden saw</h2>${checkResults(report.checks)}</section>${saved}${coverage}`,
    script,
    action,
  );
}
