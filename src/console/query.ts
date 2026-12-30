import { policyRow } from "../authority/kernel/policykeys.js";
import { escHtml } from "../render/escape.js";
import { noticeBox } from "./components.js";

export interface QueryParamSpec<K extends string = string> {
  readonly name: K;
  readonly label: string;
  readonly accepted: readonly string[];
  /** Custom validator when accepted values are a pattern rather than a closed enum. */
  readonly accept?: (value: string) => boolean;
  /** Human-readable description of accepted values when `accept` is used. */
  readonly acceptedLabel?: string;
  /** Treat empty values (`?k=`) from HTML filter forms as unset rather than invalid. */
  readonly allowEmpty?: boolean;
}

export interface IgnoredQueryParam {
  readonly name: string;
  readonly value: string;
  readonly reason: "unknown" | "invalid";
  readonly accepted: readonly string[];
  readonly acceptedLabel?: string;
}

export interface ParsedQuery<K extends string> {
  readonly values: Partial<Record<K, string>>;
  readonly clean: URLSearchParams;
  readonly ignored: readonly IgnoredQueryParam[];
  readonly noticeHtml: string;
}

/**
 * Uniform console query parser: unknown parameters and invalid values are ignored (never 400 on ordinary read pages).
 * Returns cleaned valid parameters plus a canonical Notice naming every ignored parameter/value and a Clear link.
 */
export function parseAllowedQuery<K extends string>(
  query: URLSearchParams,
  specs: readonly QueryParamSpec<K>[],
  cleanHref: string,
): ParsedQuery<K> {
  const byName = new Map<string, QueryParamSpec<K>>(specs.map((s) => [s.name, s]));
  const values: Partial<Record<K, string>> = {};
  const clean = new URLSearchParams();
  const ignored: IgnoredQueryParam[] = [];
  const seen = new Set<string>();

  for (const [rawKey, rawVal] of query.entries()) {
    const key = rawKey.trim();
    const val = rawVal.trim();
    const spec = byName.get(key);
    if (spec === undefined) {
      if (!seen.has(`u:${key}:${val}`)) {
        seen.add(`u:${key}:${val}`);
        ignored.push({ name: key, value: val, reason: "unknown", accepted: [] });
      }
      continue;
    }
    if (val === "" && spec.allowEmpty === true) continue;
    const ok = spec.accept !== undefined ? spec.accept(val) : spec.accepted.includes(val);
    if (ok) {
      values[spec.name] = val;
      clean.append(spec.name, val);
    } else if (!seen.has(`i:${key}:${val}`)) {
      seen.add(`i:${key}:${val}`);
      ignored.push({
        name: key,
        value: val,
        reason: "invalid",
        accepted: spec.accepted,
        ...(spec.acceptedLabel === undefined ? {} : { acceptedLabel: spec.acceptedLabel }),
      });
    }
  }

  return {
    values,
    clean,
    ignored,
    noticeHtml: ignoredQueryNotice(ignored, specs, cleanHref),
  };
}

/** Build the one canonical Notice for ignored query parameters or invalid filter values. */
export function ignoredQueryNotice(
  ignored: readonly IgnoredQueryParam[],
  specs: readonly QueryParamSpec[],
  cleanHref: string,
): string {
  if (ignored.length === 0) return "";
  const parts = ignored.map((item) => {
    const shownVal = item.value === "" ? "(empty)" : item.value;
    if (item.reason === "unknown") {
      const allowedNames = specs.map((s) => s.name);
      const acceptText =
        allowedNames.length === 0
          ? "This page accepts no query parameters."
          : `Accepted parameters: ${allowedNames.join(", ")}.`;
      return `Ignored unknown parameter ${escHtml(item.name)}. ${escHtml(acceptText)}`;
    }
    const acceptedText = item.acceptedLabel ?? (item.accepted.length > 0 ? item.accepted.join(", ") : "none");
    return `Ignored ${escHtml(item.name)}=${escHtml(shownVal)}; accepted values: ${escHtml(acceptedText)}.`;
  });
  return noticeBox({
    tone: "info",
    messageHtml: parts.join(" "),
    next: { href: cleanHref, label: "Clear" },
    attrs: ' data-query-ignored="true"',
  });
}

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

const anyNonEmpty = (name: string): QueryParamSpec => ({
  name,
  label: name,
  accepted: [],
  accept: (v) => !hasControlChar(v),
  acceptedLabel: "text",
});

const INSTALL_QUERY_SPECS: readonly QueryParamSpec[] = Object.freeze([
  { name: "window", label: "Window", accepted: ["24h", "7d", "30d", "90d", "365d"] },
]);

const RULE_TECH_ID = /^T[0-9]{4}(?:\.[0-9]{3})?$/;

const RULES_QUERY_SPECS: readonly QueryParamSpec[] = Object.freeze([
  { name: "source", label: "Source", accepted: ["warden", "pack", "lane", "yours"], allowEmpty: true },
  { name: "sev", label: "Severity", accepted: ["critical", "high", "medium", "low", "info"], allowEmpty: true },
  {
    name: "status",
    label: "Status",
    accepted: ["live", "shadow", "off", "withdrawn", "not_adopted", "field_changed", "unavailable"],
    allowEmpty: true,
  },
  {
    name: "tech",
    label: "Technique",
    accepted: [],
    accept: (v) => RULE_TECH_ID.test(v),
    acceptedLabel: "ATT&CK technique id",
    allowEmpty: true,
  },
  {
    name: "page",
    label: "Page",
    accepted: [],
    accept: (v) => /^[1-9][0-9]*$/.test(v) && Number.isSafeInteger(Number(v)),
    acceptedLabel: "a positive page number",
  },
  { name: "found", label: "Found", accepted: ["7"], allowEmpty: true },
  { name: "unread", label: "Unread", accepted: ["1"], allowEmpty: true },
  {
    name: "events_before",
    label: "Events before",
    accepted: [],
    accept: (v) => !hasControlChar(v),
    acceptedLabel: "cursor",
    allowEmpty: true,
  },
]);

const FINDINGS_ROUTE_QUERY_SPECS: readonly QueryParamSpec[] = Object.freeze([
  ...[
    "sev",
    "severity",
    "state",
    "rule",
    "acct",
    "account",
    "verdict",
    "decided",
    "handled",
    "region",
    "resource_type",
    "source",
    "age",
    "q",
    "problem",
    "view",
    "case",
    "lineage",
    "theme",
    "story",
    "from",
    "page",
  ].map(anyNonEmpty),
]);

// The page number as the list reads it (pages/vulns.ts pageOf).
const VULN_PAGE: QueryParamSpec = {
  name: "page",
  label: "Page",
  accepted: [],
  accept: (v) => /^[1-9][0-9]{0,5}$/.test(v),
  acceptedLabel: "a positive page number",
};

const VULN_ROUTE_QUERY_SPECS: readonly QueryParamSpec[] = Object.freeze(
  [
    "band",
    "source",
    "account",
    "region",
    "kind",
    "exploited",
    "internet",
    "confidence",
    "fix",
    "unit",
    "raw",
    "p",
    "q",
  ].map(anyNonEmpty),
);

const ROUTE_QUERY_SPECS: Readonly<Record<string, readonly QueryParamSpec[]>> = Object.freeze({
  "/health": INSTALL_QUERY_SPECS,
  "/setup": INSTALL_QUERY_SPECS,
  "/release": INSTALL_QUERY_SPECS,
  "/footprint": INSTALL_QUERY_SPECS,
  "/uninstall": INSTALL_QUERY_SPECS,
  "/install": INSTALL_QUERY_SPECS,
  "/install/pieces": INSTALL_QUERY_SPECS,
  "/install/reference/:section": INSTALL_QUERY_SPECS,
  "/install/reference/health": INSTALL_QUERY_SPECS,
  "/findings": FINDINGS_ROUTE_QUERY_SPECS,
  "/findings.csv": FINDINGS_ROUTE_QUERY_SPECS,
  "/findings/rows": FINDINGS_ROUTE_QUERY_SPECS,
  "/rules": RULES_QUERY_SPECS,
  "/rules/new": [anyNonEmpty("draft")],
  "/runs": ["page", "requested", "finding", "reason"].map(anyNonEmpty),
  "/posture": [anyNonEmpty("page")],
  "/posture/ranking": [anyNonEmpty("page")],
  "/settings": ["find", "tab", "advisories"].map(anyNonEmpty),
  "/settings/change/:key": [
    anyNonEmpty("instance"),
    {
      name: "resource",
      label: "Resource",
      accepted: [],
      acceptedLabel: "a resource identifier or ARN",
      accept: (value) => policyRow("assets.public_by_design")?.check(value) === true,
    },
    {
      name: "subject",
      label: "Rule ID",
      accepted: [],
      acceptedLabel: "a rule ID such as V-001",
      accept: (value) => {
        const row = policyRow("rules.status");
        return row?.shape === "map" && row.subject?.(value) === true;
      },
    },
  ],
  "/vulnerabilities": [...VULN_ROUTE_QUERY_SPECS, VULN_PAGE],
  "/vulnerabilities/long-tail": VULN_ROUTE_QUERY_SPECS,
  "/vulnerabilities/where": [anyNonEmpty("p")],
  "/vulnerabilities/search": ["q", "p"].map(anyNonEmpty),
  "/vulnerabilities/software": ["q", "p"].map(anyNonEmpty),
  "/chat": [anyNonEmpty("case")],
  "/c/:case_id": [{ name: "format", label: "Format", accepted: ["json"] }],
  "/f/:id": [{ name: "format", label: "Format", accepted: ["json"] }],
  "/findings/:id": [
    { name: "format", label: "Format", accepted: ["json"] },
    {
      name: "recheck",
      label: "Fix noted",
      accepted: [],
      accept: (value) => /^[0-9]{13}\.[0-9a-f]{64}$/.test(value),
      acceptedLabel: "a confirmation from the finding page",
    },
  ],
  "/plans/:id": [anyNonEmpty("done")],
  "/genesis": [
    { name: "change", label: "Change", accepted: ["1"] },
    { name: "words", label: "Words", accepted: ["1"] },
    { name: "options", label: "Options", accepted: ["1"] },
  ],
  "/passkeys": ["enrolled", "removed"].map(anyNonEmpty),
  "/defend/plans/:id": [anyNonEmpty("done")],
});

/** Routes that validate query parameters themselves and intentionally return 400 on invalid values. */
const SELF_VALIDATING_QUERY_ROUTES: ReadonlySet<string> = new Set(["/now/live"]);

/** Declared query parameter specs for a console HTML route template. */
export function routeQuerySpecs(template: string): readonly QueryParamSpec[] {
  return ROUTE_QUERY_SPECS[template] ?? [];
}

/** Validate and clean query parameters for a matched GET route before running its handler. */
export function cleanRouteQuery(
  query: URLSearchParams,
  template: string,
  cleanPath: string,
): { readonly clean: URLSearchParams; readonly noticeHtml: string } {
  if (query.size === 0 || SELF_VALIDATING_QUERY_ROUTES.has(template)) {
    return { clean: query, noticeHtml: "" };
  }
  const parsed = parseAllowedQuery(query, routeQuerySpecs(template), cleanPath);
  return { clean: parsed.clean, noticeHtml: parsed.noticeHtml };
}

/** Insert the canonical ignored-query notice once at the top of `<main>` when unknown/invalid query params were sent. */
export function injectQueryNotice(
  html: string,
  query: URLSearchParams,
  template: string,
  cleanPath: string,
  prebuiltNotice?: string,
): string {
  if (html.includes('data-query-ignored="true"')) return html;
  const notice =
    prebuiltNotice !== undefined
      ? prebuiltNotice
      : query.size === 0
        ? ""
        : parseAllowedQuery(query, routeQuerySpecs(template), cleanPath).noticeHtml;
  if (notice === "") return html;
  return html.replace(/(<main\b[^>]*>)/i, (_match, open: string) => `${open}${notice}`);
}
