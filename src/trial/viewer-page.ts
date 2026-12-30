import { MARK } from "../console/brand-geometry.js";
import { calloutBox, pageShellHeader } from "../console/components.js";
import { escHtml, TAG_CLOSE, TAG_OPEN, untrustedHtml } from "../render/escape.js";
import { LISTENER_POLICIES, SSL_POLICY } from "../verifier/actions/table.js";
import type { AttemptRecord, Denial, Observation, Receipt } from "./contract.js";
import type { OpenSnapshot } from "./files.js";
import { scanActions } from "./operations.js";
import { receiptKey } from "./receipts.js";
import {
  beforeRerun,
  caveats,
  countThings,
  isPartial,
  offersCloudFront,
  quietVerdict,
  recovery,
  sortFindings,
} from "./viewer-verdict.js";

const outcomes: Record<Receipt["outcome"] | AttemptRecord["outcome"], string> = {
  complete: "Completed",
  absent: "Resource absent",
  partial: "Partial",
  cap: "Read limit reached",
  refused: "Read refused",
  denied: "Denied",
  throttled: "Throttled",
  expired: "Sign-in rejected",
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
small,.sub,.scope,.limits,.counts,.foot,article p,td,th,summary { color:var(--muted); font-size:13px }
.sub,.next { margin-top:8px }
.sub code { display:inline-block }
.verdict { font-size:20px; font-weight:600; line-height:1.3; margin-top:12px }
.verdict[data-attention=review] { color:var(--warn) }
.next { display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin-top:16px }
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
.warn>*+* { margin-top:8px }
.warn code { display:inline-block }
.warn ul { display:grid; grid-template-columns:repeat(auto-fill,minmax(min(100%,400px),1fr)) }
.warn li { border:0; margin:0; padding:2px 0 }
.limits { margin-top:12px }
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
li p { margin-top:4px }
li b { color:var(--ink) }
li .estate-name { font:13px/1.45 var(--mono); color:var(--ink) }
li details { margin-top:4px }
.results li summary { padding:4px 0 }
h1 code { font-size:.86em }
li details[open] .estate-name { display:inline-block; margin-top:4px }
.estate-name { background:var(--raised); padding:2px 4px; border-radius:4px; box-decoration-break:clone }
summary { cursor:pointer }
summary::marker { color:var(--muted) }
summary:hover { color:var(--hover) }
.results summary { padding:12px 16px; color:var(--muted) }
.results summary:hover { background:var(--raised); color:var(--ink) }
.foot { margin-top:32px; padding-top:16px; border-top:1px solid var(--rule) }
th[scope] { color:var(--ink) }
table { table-layout:fixed; border-spacing:0; width:100% }
th,td { text-align:left; vertical-align:top; padding:10px 16px }
th { font-weight:400; width:52% }
tbody th,td { border-top:1px solid var(--rule) }
td details[open] summary { margin-bottom:8px }
.how { margin-top:24px }
.how>summary { font-size:15px; color:var(--ink) }
.how .scope,.how>p { margin:12px 0 }
.how>p { color:var(--muted); font-size:13px }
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
  article,.results summary,th,td { padding:12px }
  th { width:46% }
}
`;

function page(nonce: string, title: string, body: string, script = "", action = ""): string {
  const header = `<header><div class="brand"><svg viewBox="0 0 64 64" width="28" height="28" aria-hidden="true">
    <path fill="currentColor" fill-rule="evenodd" d="${MARK.mono}"/></svg>Warden<small>Local trial report</small></div>${action}</header>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escHtml(title)}</title><style nonce="${nonce}">${css}</style></head><body><main>${header}${body}</main>${script}</body></html>`;
}

// The command stands apart from its sentence, so a narrow page never breaks it at the dashes.
const rerunNote = (retained: boolean) =>
  beforeRerun(retained).replace("warden try --clear", "<code>warden try --clear</code>");

// The one next step when the page cannot be shown, with the command ready to paste. The viewer that answers still blocks
// a new look, so what clears the way comes before the button.
const expired = (retained: boolean) =>
  `<h1>This link has expired. Run <code id="command">warden try</code> again.</h1>
  <p class="sub">${rerunNote(retained)}</p>
  <p class="next"><button type="button" id="copy">Copy <code>warden try</code></button><small id="copied" role="status"></small></p>`;

// Copies the command, or selects it where the browser refuses the clipboard, so there is always a way to take it.
const copyScript = `
    const copy = document.getElementById("copy");
    if (copy) copy.addEventListener("click", async () => {
      const said = document.getElementById("copied");
      try {
        await navigator.clipboard.writeText("warden try");
        said.textContent = "Copied.";
      } catch {
        window.getSelection().selectAllChildren(document.getElementById("command"));
        said.textContent = "Selected. Copy it with your keyboard.";
      }
    });`;

export function launchPage(nonce: string, retained: boolean): string {
  const script = `<script nonce="${nonce}">
    const token = window.location.hash.slice(1);
    window.history.replaceState(null, "", window.location.pathname);
    const unavailable = () => {
      document.getElementById("link-error").hidden = false;
      const opening = document.getElementById("opening");
      if (opening) opening.hidden = true;
    };${copyScript}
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
    "Warden local report",
    `<div id="opening"><h1>Opening your report</h1></div>
    <div id="link-error" role="alert" hidden>${expired(retained)}
    <p class="sub">Already opened it here? <a href="coverage">Go back to the report</a>.</p></div>`,
    script,
  );
}

export function viewerRefusalPage(nonce: string, retained: boolean, addressMismatch = false): string {
  if (addressMismatch)
    return page(
      nonce,
      "Report unavailable",
      pageShellHeader("This address does not match the report") +
        calloutBox(
          "Open the original 127.0.0.1 link. For SSH forwarding, use the same local and remote port shown in the terminal.",
          "warn",
        ),
    );
  return page(nonce, "Link expired", expired(retained), `<script nonce="${nonce}">${copyScript}</script>`);
}

type Check = OpenSnapshot["report"]["checks"][number];

const checkWords: Record<Check["status"], string> = {
  complete: "Completed",
  partial: "Partial",
  gap: "Not read",
  "not-applicable": "Not applicable",
  "out-of-scope": "Outside scope",
};

const titles = new Map([
  ["sts.identity", "AWS account identity"],
  ["sts.mfa", "Multi-factor authentication"],
  ["pq.elbv2.load-balancers", "Application and Network Load Balancers"],
  ["pq.elbv2.listeners", "ALB and NLB listeners"],
  ["pq.elbv2.tag-keys", "Load balancer tags"],
  ["pq.elbv2.ssl-policies", "TLS policies"],
  ["pq.elbv2.certificates", "TLS certificates"],
  ["pq.classic.load-balancers", "Classic Load Balancers"],
  ["pq.classic.policies", "Classic Load Balancer policies"],
  ["pq.cloudfront.distributions", "CloudFront distributions"],
  ["pq.cloudfront.tenants", "CloudFront distribution tenants"],
  ["pq.cloudfront.groups", "CloudFront connection groups"],
  ["pq.cloudfront.distribution", "CloudFront distribution settings"],
  ["pq.cloudfront.origin-access-control", "CloudFront origin access controls"],
  ["pq.cloudfront.vpc-origin", "CloudFront VPC origins"],
]);

const advice: Record<Observation["detailKind"], string> = {
  review: "Review the listener policy: its published groups do not include post-quantum hybrid ML-KEM.",
  hybrid: "Post-quantum hybrid ready: the published groups include ML-KEM.",
  network: "Hybrid policy configured. Exact groups unknown.",
  unknown: "Key exchange groups unknown. Check the listener policy.",
  plainListener: "Accepts HTTP. No redirect to HTTPS was confirmed.",
  classic: "Classic listener. Hybrid key exchange is unverified.",
  viewerTls: "The published viewer policy includes TLS 1.3.",
  viewerUnknown: "Viewer key exchange unknown.",
  plainViewer: "CloudFront viewer allows HTTP (allow-all). Review the viewer protocol policy.",
};

const adviceFor = ({ detailKind, attention }: Observation) =>
  detailKind === "plainListener" && attention === "ok"
    ? "Redirects HTTP to HTTPS by default. Other listener rules were not checked."
    : advice[detailKind];

// The code chip marks the boundary here. Remove only the renderer's delimiters, after it has escaped the value, marked
// controls, withheld links and isolated direction.
const label = (name: string) =>
  untrustedHtml(name, { max: 2048 }).replace(`>${TAG_OPEN}`, ">").replace(`${TAG_CLOSE}</code>`, "</code>");

// AWS's own TLS policy names, whole and in one of three closed shapes. "TLSv1.2_2021" reads as a domain to the renderer
// that defuses links, so a name of exactly this shape is escaped and shown as AWS writes it. Any other value, whatever
// it resembles, still takes the untrusted path.
const CLOUDFRONT_POLICY = /^(?:SSLv3|TLSv1|TLSv1(?:\.[1-3])?_20[0-9]{2})$/;
function policyName(name: string): string {
  if (!SSL_POLICY.test(name) && !CLOUDFRONT_POLICY.test(name)) return label(name);
  return `<bdi class="untrusted"><code class="estate-name" translate="no">${escHtml(name)}</code></bdi>`;
}

// The load balancer a subject names, from the shapes AWS gives its ARN, its listeners' ARNs and its own DNS name. A
// subject of any other shape is shown whole.
const BALANCER_ARN =
  /^arn:aws(?:-[a-z]+)*:elasticloadbalancing:[a-z0-9-]{1,32}:[0-9]{12}:(?:loadbalancer|listener)\/(app|net)\/([A-Za-z0-9-]{1,32})\/[0-9a-f]{16}(?:\/[0-9a-f]{16})?$/;
const ALB_DNS = /^(?:internal-)?([A-Za-z0-9-]{1,32})-[0-9]{1,12}\.[a-z0-9-]{1,32}\.elb\.amazonaws\.com(?:\.cn)?$/;
const NLB_DNS = /^([A-Za-z0-9-]{1,32})-[0-9a-f]{16}\.elb\.[a-z0-9-]{1,32}\.amazonaws\.com(?:\.cn)?$/;
type Kind = keyof typeof LISTENER_POLICIES;
function balancer(subject: string): { kind: Kind; name: string; full: string } | null {
  const arn = BALANCER_ARN.exec(subject);
  if (arn?.[2] !== undefined)
    return { kind: arn[1] === "net" ? "network" : "application", name: arn[2], full: "Full ARN" };
  const alb = ALB_DNS.exec(subject)?.[1];
  if (alb !== undefined) return { kind: "application", name: alb, full: "Full address" };
  const nlb = NLB_DNS.exec(subject)?.[1];
  return nlb === undefined ? null : { kind: "network", name: nlb, full: "Full address" };
}

// The policy Defend itself moves this kind of listener to. Of the two it accepts, the one that needs the least of the
// clients: the last in the product's table.
function target(item: Observation, kind: Kind | undefined): string {
  if (item.detailKind !== "review") return "";
  const policy = LISTENER_POLICIES[kind ?? (item.protocol === "TLS" ? "network" : "application")].at(-1) ?? "";
  const clients = policy.includes("TLS13-1-3-")
    ? "It accepts TLS 1.3 only, so test older clients first."
    : "It still accepts TLS 1.2 clients.";
  return `<p>Recommended policy: <code class="estate-name">${policy}</code>. ${clients}</p>`;
}

function observation(item: Observation): string {
  const lb = balancer(item.subject);
  const facts = [
    lb === null ? label(item.subject) : `<b>${label(lb.name)}</b>`,
    item.protocol ? label(item.protocol) : "",
    item.port == null ? "" : `port ${item.port}`,
    item.policy ? `Policy ${policyName(item.policy)}` : "",
  ].filter((part) => part !== "");
  return `<li>${facts.join(" · ")}
    <strong class="${item.attention}">${adviceFor(item)}</strong>${target(item, lb?.kind)}
    ${lb === null ? "" : `<details><summary>${lb.full}</summary>${label(item.subject)}</details>`}</li>`;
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

function clockTime(value: number): string {
  const iso = new Date(value).toISOString();
  return `<time datetime="${iso}" title="${iso}">${iso.slice(11, 16)} UTC</time>`;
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

// The answer first: what needs attention, counted by the kind of thing a person would open to fix it.
function verdict({ report, retained }: OpenSnapshot): string {
  const { review } = sortFindings(report);
  const caveat = caveats(report)
    .map((line) => `<p class="sub">${line}</p>`)
    .join("");
  if (review.length)
    return `<p class="verdict" data-attention="review">${countThings(review)} ${review.length === 1 ? "needs" : "need"} attention</p>${caveat}`;
  const { headline, detail, command } = quietVerdict(report);
  const next =
    command === undefined ? "" : ` <code>${escHtml(command)}</code></p><p class="sub">${rerunNote(retained)}`;
  return `<p class="verdict">${headline}</p>${detail === undefined ? "" : `<p class="sub">${detail}${next}</p>`}${caveat}`;
}

// Why the numbers above are not the whole answer, and the one thing that would complete them.
function coverageNote({ report, retained }: OpenSnapshot, unread: boolean): string {
  const fix = recovery(report);
  if (!fix && !isPartial(report)) return "";
  const code = (text: string) => `<code>${escHtml(text)}</code>`;
  const state = unread
    ? "<strong>Nothing was read.</strong> This is not a clean result."
    : "<strong>Partial coverage.</strong> Some reads failed or reached a limit. Attention counts cover only examined resources.";
  const steps = fix
    ? `<p>${fix.advice} ${code(fix.command)} again${fix.permissions.length ? ":" : "."}</p>
    ${fix.permissions.length ? `<ul aria-label="Permissions to ask for">${fix.permissions.map((name) => `<li>${code(name).replace(":", ":<wbr>")}</li>`).join("")}</ul>` : ""}
    ${fix.elsewhere ? `<p>Meant another sign-in or Region? Run ${code(fix.elsewhere)}</p>` : ""}
    <p>${rerunNote(retained)}</p>`
    : "";
  return `<div class="warn"><p>${state}</p>${steps}</div>`;
}

// Where the report is and when it goes. A kept report outlives its page, so the two ends are said apart.
function footer(snapshot: OpenSnapshot, closesAt: number | undefined): string {
  const by = closesAt === undefined ? "" : `, or by ${clockTime(closesAt)}`;
  const words = snapshot.retained
    ? `This page closes when you finish${by}. The report stays on this machine until you run <code>warden try --clear</code>, or until the first run after ${reportTime(snapshot.expiresAt)}.`
    : `This report is only on this machine. It is deleted when you finish${by}.`;
  return `<footer class="foot">${words}</footer>`;
}

/** `closesAt` is when the viewer closes this page if nobody loads it again. */
export function coveragePage(nonce: string, snapshot: OpenSnapshot, closesAt?: number): string {
  const { report } = snapshot;
  const { account, region, partition } = report.scope;
  const count = (status: Check["status"]) => report.checks.filter((row) => row.status === status).length;
  const reviews = sortFindings(report).review.length;
  const { kind } = quietVerdict(report);
  const known = reviews > 0 || ["clear", "empty"].includes(kind);
  const unread = kind === "unread";
  const partialCount = count("partial");
  const gaps = count("gap");
  const metric = (label: string, value: number | string, warn = false) =>
    `<div>${label}<strong${warn ? ' class="review"' : ""}>${value}</strong></div>`;
  const strip = `<section aria-label="What needs attention"><div class="metrics">
    ${metric("Needs attention", known ? reviews : "Unknown", reviews > 0)}
    ${metric("Completed", count("complete"))}${metric("Partial", partialCount, partialCount > 0)}
    ${metric("Not read", gaps, gaps > 0)}${metric("Not applicable", count("not-applicable"))}</div>
    ${coverageNote(snapshot, unread)}
    </section>`;
  const isolation =
    snapshot.isolation === undefined
      ? ""
      : `<span>Container isolation <b>${
          {
            default: "Default engine user namespace",
            rootless: "Rootless engine",
            remapped: "Remapped engine user namespace",
          }[snapshot.isolation]
        }</b></span>`;
  const title = report.command === "try" ? "TLS and post-quantum checks" : "Post-quantum readiness";
  const action = `<div id="action" role="status"><button type="button">Finish${unread ? "" : " &amp; show <code>warden setup</code>"}</button></div>`;
  const header = `<h1>${title}</h1>${verdict(snapshot)}
    <div class="scope"><span>Account <b>${escHtml(account)}</b></span><span>Region <b>${escHtml(region)}</b></span>
    <span>Captured ${reportTime(report.observedAt)}</span></div>`;
  const how = `<details class="how"><summary>How this was read</summary>
    <div class="scope"><span>Partition <b>${escHtml(partition)}</b></span>${isolation}
    <span>Release <b>${escHtml(report.release.release)}</b></span></div>
    <p>The scan can make only these AWS reads: ${scanActions(offersCloudFront(report))}. No findings or inventory are sent to us.</p>
    <p>Read list SHA-256 <code>${escHtml(report.release.manifestSha256)}</code></p>
    ${report.receipts.length ? receiptTable(report) : "<p>No operation receipts were recorded.</p>"}</details>`;
  const edge = offersCloudFront(report) ? " and on CloudFront across the whole account" : "";
  const limits = `<p class="limits">Covers only TLS on load balancers in this Region${edge}. Nothing else was read, and Warden made no AWS writes. This checks settings, not live connections.</p>`;
  const script = `<script nonce="${nonce}">
    const button = document.querySelector("button");
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const result = await fetch("finish", { method: "POST", credentials: "same-origin", redirect: "error" });
        if (!result.ok) throw Error();
        document.getElementById("action").textContent = "Viewer closed. Return to your terminal${unread ? "" : " for the warden setup command"}.";
      } catch {
        document.getElementById("action").textContent = "Check your terminal. If the report is still open, press Enter there and answer y.";
      }
    });
  </script>`;
  return page(
    nonce,
    `${title} · Warden`,
    // Keep the limits visible before results so a short list cannot be mistaken for a clean account.
    `${header}${strip}${limits}<section><h2>What Warden saw</h2>${checkResults(report.checks)}</section>${how}${footer(snapshot, closesAt)}`,
    script,
    action,
  );
}
