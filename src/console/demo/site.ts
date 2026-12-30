import { createHash } from "node:crypto";

// the static demo's address book and its estate guard. A path without a query is written at <path>/index.html and its
// links are left exactly as the console wrote them, so the client's own selectors (the rail's counts, the command menu)
// still match.

/** Where the demo keeps its recording: the manifest, the client runtime and the content-addressed bodies. */
export const RECORDING_VERSION = "0.1.1";
export const DEMO_DIR = "_demo";
export const DEMO_INTEGRITY_FILE = `${DEMO_DIR}/integrity.json`;
export const DEMO_SIGN_PATH = "/sign/";

export interface DemoIntegrityManifest {
  readonly v: 1;
  readonly root_sha256: string;
  readonly files: Readonly<Record<string, string>>;
}

function sha256Of(data: string | Buffer): string {
  return createHash("sha256")
    .update(typeof data === "string" ? Buffer.from(data, "utf8") : data)
    .digest("hex");
}

/** Deterministic SHA-256 integrity manifest over every generated demo file, excluding the manifest itself. */
export function computeDemoIntegrity(files: ReadonlyMap<string, string | Buffer>): DemoIntegrityManifest {
  const entries: [string, string][] = [];
  for (const name of [...files.keys()].sort()) {
    if (name === DEMO_INTEGRITY_FILE) continue;
    const data = files.get(name);
    if (data !== undefined) entries.push([name, sha256Of(data)]);
  }
  const map = Object.fromEntries(entries);
  const root_sha256 = sha256Of(JSON.stringify(entries));
  return { v: 1, root_sha256, files: map };
}

/** Verify that no generated demo byte was hand-edited after export. */
export function verifyDemoIntegrity(
  files: ReadonlyMap<string, string | Buffer>,
  manifest: DemoIntegrityManifest,
): { readonly ok: boolean; readonly mismatches: readonly string[] } {
  const current = computeDemoIntegrity(files);
  const mismatches: string[] = [];
  const allNames = new Set([...Object.keys(manifest.files), ...Object.keys(current.files)]);
  for (const name of [...allNames].sort()) {
    const want = manifest.files[name];
    const got = current.files[name];
    if (want !== got) mismatches.push(name);
  }
  if (current.root_sha256 !== manifest.root_sha256 && mismatches.length === 0) {
    mismatches.push("root_sha256");
  }
  return { ok: mismatches.length === 0, mismatches };
}
export const DEMO_WARRANT_PATH = "/warrant/";
/** Where the one Settings change the demo walks end to end is written: /walk/settings/<key>/. */
export const DEMO_WALK_PREFIX = "/walk/settings/";

export const DEMO_INSTALL_URL = "https://wardensec.ai/install";
/** The website, and its page on how the install works (the banner's way back to the site). */
export const DEMO_SITE_URL = "https://wardensec.ai/";
export const DEMO_HOW_INSTALL_URL = "https://wardensec.ai/install";
export const DEMO_TOUR_PATH = `/${DEMO_DIR}/tour.js`;

const SAFE = /[^A-Za-z0-9.-]/g;

/** A query as a single path segment: every character outside [A-Za-z0-9.-] is spelled _<hex>, so the map is 1:1. */
export function querySlug(search: string): string {
  const q = search.startsWith("?") ? search.slice(1) : search;
  return q.replace(SAFE, (c) => `_${c.charCodeAt(0).toString(16)}`);
}

export function staticUrl(url: string): string {
  const hashAt = url.indexOf("#");
  const hash = hashAt < 0 ? "" : url.slice(hashAt);
  const bare = hashAt < 0 ? url : url.slice(0, hashAt);
  const qAt = bare.indexOf("?");
  if (qAt < 0 || qAt === bare.length - 1) return (qAt < 0 ? bare : bare.slice(0, qAt)) + hash;
  const path = bare.slice(0, qAt);
  const base = path.endsWith("/") ? path : `${path}/`;
  return `${base}q/${querySlug(bare.slice(qAt))}/${hash}`;
}

export function fileFor(url: string): string {
  const s = staticUrl(url).replace(/#.*$/, "");
  const trimmed = s.replace(/^\/+/, "").replace(/\/+$/, "");
  return trimmed === "" ? "index.html" : `${trimmed}/index.html`;
}

/** True when the path names a file of its own (a stylesheet or a face under /a/, or something under /_demo/). */
export function isAssetPath(path: string): boolean {
  return /^\/a\/[A-Za-z0-9._-]+\.[a-z0-9]+$/.test(path) || path.startsWith(`/${DEMO_DIR}/`);
}

/** The short key a hand-off is stored under: the first 20 hex characters of its sha256. */
export function handoffKey(fragment: string): string {
  return createHash("sha256").update(fragment, "utf8").digest("hex").slice(0, 20);
}

export function unescapeAttr(v: string): string {
  return v
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export function escapeAttr(v: string): string {
  return v.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}
const escAttr = escapeAttr;

const SIGNER_LINK = /(["'])\/__local\/(sign|warrant)#([A-Za-z0-9_-]+)\1/g;
/** The crawler writes the console's full filtered response alongside the matching static view. */
export function findingsCsvPath(url: string): string {
  return `/findings/q/${querySlug(url.slice("/findings.csv?".length))}/findings.csv`;
}

// Only downloads without a recording become plain text.
const DOWNLOAD_LINK =
  /<a\b[^>]*\bhref="(?:\/vulnerabilities\/long-tail\.(?:csv|json)\?[^"]*|\/(?:f|findings)\/[A-Za-z0-9_-]+\?format=json)"[^>]*>(.*?)<\/a>/g;
const QUERY_ATTR = /\b(href|src|action)="(\/[^"]*\?[^"]*)"/g;

export interface Rewritten {
  readonly text: string;
  /** Every signer hand-off the text linked to, by kind, keyed as the rewritten link names it. */
  readonly handoffs: readonly { kind: "sign" | "warrant"; key: string; fragment: string }[];
}

/**
 * One body as the static site serves it: a link with a query points at its /q/ page, and a link to the signer points at
 * the demo's signer page with the hand-off's key in place of the hand-off.
 */
export function rewriteBody(text: string): Rewritten {
  const handoffs: { kind: "sign" | "warrant"; key: string; fragment: string }[] = [];
  let out = text.replace(SIGNER_LINK, (_m, q: string, kind: "sign" | "warrant", fragment: string) => {
    const key = handoffKey(fragment);
    handoffs.push({ kind, key, fragment });
    return `${q}${kind === "sign" ? DEMO_SIGN_PATH : DEMO_WARRANT_PATH}#${key}${q}`;
  });
  out = out.replace(DOWNLOAD_LINK, (_m, label: string) => `<span class="muted">${label}</span>`);
  out = out.replace(QUERY_ATTR, (m, attr: string, value: string) => {
    if (attr === "action") return m;
    const url = unescapeAttr(value);
    if (attr === "href" && url.startsWith("/findings.csv?")) {
      return `href="${findingsCsvPath(url)}" download="findings.csv"`;
    }
    if (url.startsWith("/findings/rows") || url.startsWith("/now/live")) return m;
    return `${attr}="${escAttr(staticUrl(url))}"`;
  });
  return { text: out, handoffs };
}

export function linksIn(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/\b(?:href|src)="(\/[^"]*)"/g)) {
    const v = unescapeAttr(m[1] ?? "").replace(/#.*$/, "");
    if (v !== "" && !v.startsWith("//")) out.push(v);
  }
  return out;
}

export function cssLinks(text: string): string[] {
  return [...text.matchAll(/url\((["']?)(\/[^)"']+)\1\)/g)].map((m) => m[2] ?? "");
}

// The demo is shared publicly, so it may carry only the scenario's fixtures. The guard is an allowlist, not a list of
// things to fear: every account number, ARN account, email, host and address in the export must be one the fixtures use
// or one reserved for documentation.

/** The fixture estate's account numbers: the dashboard fixture's three accounts and the scenario's own. */
export const FIXTURE_ACCOUNTS: ReadonlySet<string> = new Set([
  "123456789012",
  "234567890123",
  "345678901234",
  "444455556666",
  "111122223333",
  "000000000001",
]);

const DOC_EMAIL_DOMAIN = /(^|\.)(example\.com|example\.org|example\.net|example|invalid|test)$/;
// AWS's own console, by region or global, and its documentation are vendor pages the console links to; they name no
// estate.
const DOC_HOST =
  /^(?:[a-z0-9-]+\.)*(?:example\.com|example\.org|example\.net|example|invalid|test|localhost)$|^wardensec\.ai$|^www\.w3\.org$|^(?:[a-z]{2}(?:-[a-z]+)+-[0-9]\.)?console\.aws\.amazon\.com$|^docs\.aws\.amazon\.com$/;

// The console-address runbook checks the zone's delegation from outside, so its command names a public resolver. The
// address passes in that command only, as the console draws it; anywhere else it is a real address like any other.
const RUNBOOK_RESOLVER = "1.1.1.1";
const RUNBOOK_RESOLVER_COMMAND = />dig NS &quot;\$\{WARDEN_ZONE:\?Set WARDEN_ZONE\}&quot; @$/;

function docIp(ip: string): boolean {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true; // not an address
  const [a, b, c] = p as [number, number, number, number];
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a === 10 ||
    a === 127 ||
    a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254)
  );
}

/** What in `text` is outside the fixture estate. Empty when the text may be published. */
export function estateViolations(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/(?<![0-9A-Za-z_-])(\d{12})(?![0-9A-Za-z_])/g)) {
    const id = m[1] ?? "";
    if (!FIXTURE_ACCOUNTS.has(id)) out.add(`account ${id}`);
  }
  for (const m of text.matchAll(/arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d*):/g)) {
    const id = m[1] ?? "";
    if (id !== "" && !FIXTURE_ACCOUNTS.has(id)) out.add(`arn account ${id}`);
  }
  for (const m of text.matchAll(/[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g)) {
    const domain = (m[1] ?? "").toLowerCase();
    if (!DOC_EMAIL_DOMAIN.test(domain)) out.add(`email ${m[0]}`);
  }
  for (const m of text.matchAll(/\bhttps?:\/\/([A-Za-z0-9.-]+)/g)) {
    const host = (m[1] ?? "").toLowerCase();
    if (!DOC_HOST.test(host)) out.add(`host ${host}`);
  }
  // What stands before "@" in a URL is a sign-in: the link opens the host after it.
  for (const m of text.matchAll(/\bhttps?:\/\/[^\s/?#"'<>\\]*@([A-Za-z0-9.-]+)/g)) {
    const host = (m[1] ?? "").toLowerCase();
    if (!DOC_HOST.test(host)) out.add(`host ${host}`);
  }
  for (const m of text.matchAll(/(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])/g)) {
    const ip = m[1] ?? "";
    if (docIp(ip)) continue;
    if (ip === RUNBOOK_RESOLVER && RUNBOOK_RESOLVER_COMMAND.test(text.slice(Math.max(0, m.index - 64), m.index)))
      continue;
    out.add(`address ${ip}`);
  }
  // AWS's own documentation convention: an example key id says EXAMPLE, as the fixtures' do.
  for (const m of text.matchAll(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g)) {
    if (!m[0].includes("EXAMPLE")) out.add("an AWS access key id");
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) out.add("a private key");
  if (/\bxox[abposr]-[0-9A-Za-z-]{10,}/.test(text)) out.add("a chat token");
  return [...out].sort();
}
