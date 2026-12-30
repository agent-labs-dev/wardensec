export type SemanticColorMeaning =
  | "severity.critical"
  | "state.failing"
  | "state.partly_read"
  | "state.done_with_limits"
  | "state.not_yet"
  | "state.stale"
  | "state.ok"
  | "state.attack"
  | "state.signed";

export interface SemanticColorToken {
  readonly meaning: SemanticColorMeaning;
  readonly token: `--${string}`;
  readonly value: string;
  /** Pure brand hex token used for foreground text on dark grounds (always >= 4.5:1). */
  readonly textToken: string;
  readonly summary: string;
  readonly selectors: readonly string[];
}

/**
 * Single semantic colour map: each distinct console state owns one distinct CSS token built strictly from the
 * 16 --wd-* brand tokens. Critical severity, failing checks, partly read scans, done-with-limits scans,
 * not-yet states, and stale notices never collapse onto one shared colour token.
 */
export const SEMANTIC_COLOR_TOKENS: readonly SemanticColorToken[] = Object.freeze([
  Object.freeze({
    meaning: "severity.critical",
    token: "--sev-critical",
    value: "var(--wd-critical)",
    textToken: "var(--wd-critical)",
    summary: "Critical finding severity only",
    selectors: [".sev-critical", ".sev.sev-critical", ".tag.tag-critical", ".stat .n.sev-critical"],
  }),
  Object.freeze({
    meaning: "state.failing",
    token: "--tone-failing",
    value: "color-mix(in srgb,var(--wd-caution) 85%,var(--wd-text))",
    textToken: "var(--wd-caution)",
    summary: "Failing check or failed run state",
    selectors: [
      ".health-failing",
      ".tile-fail .tile-state",
      ".need-fail .need-status",
      ".st-FAILED",
      ".st-ERROR",
      ".st-DENIED",
      ".st-STOPPED",
      ".notice-bad",
    ],
  }),
  Object.freeze({
    meaning: "state.partly_read",
    token: "--tone-partly",
    value: "color-mix(in srgb,var(--wd-caution) 55%,var(--wd-text))",
    textToken: "var(--wd-text)",
    summary: "Partly read scan or incomplete coverage gap",
    selectors: [".st-PARTIAL", ".st-UNOBSERVED", ".st-THROTTLED", ".notice-warn"],
  }),
  Object.freeze({
    meaning: "state.done_with_limits",
    token: "--tone-limits",
    value: "color-mix(in srgb,var(--wd-text) 78%,var(--wd-text-muted))",
    textToken: "var(--wd-text)",
    summary: "Completed run that hit configured limits (not danger)",
    selectors: [".st-DEGRADED", ".state-limits"],
  }),
  Object.freeze({
    meaning: "state.not_yet",
    token: "--tone-not-yet",
    value: "var(--wd-text-muted)",
    textToken: "var(--wd-text-muted)",
    summary: "Not yet receiving, not due yet, or neutral pending state",
    selectors: [".st-NOT_YET", ".state-not-yet", ".tile-due .tile-state", ".need-not_due .need-status"],
  }),
  Object.freeze({
    meaning: "state.stale",
    token: "--tone-stale",
    value: "color-mix(in srgb,var(--wd-text-muted) 80%,var(--wd-text))",
    textToken: "var(--wd-text-muted)",
    summary: "Stale or aged record notice that does not look like danger",
    selectors: [".notice-stale", ".stale-mark"],
  }),
  Object.freeze({
    meaning: "state.ok",
    token: "--ok",
    value: "var(--wd-text)",
    textToken: "var(--wd-text)",
    summary: "Verified, complete, or passing state",
    selectors: [".ok", ".verified", ".st-COMPLETE", ".st-OK", ".st-RESOLVED"],
  }),
  Object.freeze({
    meaning: "state.attack",
    token: "--attack",
    value: "var(--wd-attack)",
    textToken: "var(--wd-attack)",
    summary: "Active attack in progress and nothing else",
    selectors: [".attack-strip", ".now-ember", ".case-attack", ".health-under-attack"],
  }),
  Object.freeze({
    meaning: "state.signed",
    token: "--signed",
    value: "var(--wd-seal)",
    textToken: "var(--wd-seal)",
    summary: "Signed or cryptographically held record",
    selectors: [".health-contained", ".plan-signed", ".seal", ".case-contained"],
  }),
]);

/** :root declarations for the distinct state tokens, embedded directly into CONSOLE_CSS. */
export const SEMANTIC_STATE_ROOT_CSS = SEMANTIC_COLOR_TOKENS.filter((t) => t.token.startsWith("--tone-"))
  .map((t) => `${t.token}:${t.value}`)
  .join(";");

/**
 * Selectors that must never carry a text underline: headings, counts, zero counts, and list/table labels.
 * Running prose links keep underline; structural links communicate affordance through surface and focus styling.
 */
export const NO_UNDERLINE_SELECTORS: readonly string[] = Object.freeze([
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "h1 a",
  "h2 a",
  "h3 a",
  "h4 a",
  ".band-head a",
  ".card-head a",
  ".page-head a",
  ".page-title a",
  ".count",
  ".cnt",
  ".num",
  ".num a",
  "td.num a",
  ".stat .n",
  "a.stat .n",
  "a.stat:hover .n",
  "[data-count]",
  "[data-zero-count]",
  ".group-row>a",
  "table.rules td a",
  "table.estate td a",
]);
