import { escHtml } from "../render/escape.js";

export type PillTone = "ok" | "warn" | "bad" | "neutral";
export type CalloutTone = "info" | "warn" | "bad";
export type NoticeTone = "info" | "warn" | "bad" | "stale";

export interface ShellHeaderOptions {
  readonly pillHtml?: string;
  readonly subtitle?: string;
  readonly controlsHtml?: string;
  readonly className?: string;
}

/** Canonical page title header shared across Overview, Findings, and other console pages. */
export function pageShellHeader(title: string, options: ShellHeaderOptions = {}): string {
  const cls = options.className ? ` ${escHtml(options.className)}` : "";
  const pill = options.pillHtml ?? "";
  const sub = options.subtitle === undefined ? "" : `<p class="sub">${escHtml(options.subtitle)}</p>`;
  const controls = options.controlsHtml ?? "";
  return `<div class="page-title${cls}" data-shell-header><h1>${escHtml(title)}</h1>${pill}${sub}${controls}</div>`;
}

export interface NoticeInput {
  readonly tone: NoticeTone;
  readonly messageHtml: string;
  readonly heading?: string;
  readonly source?: string;
  readonly at?: string;
  readonly time?: string;
  readonly next?: { readonly href: string; readonly label: string };
  readonly attrs?: string;
  readonly className?: string;
  readonly exactClass?: boolean;
  readonly tag?: "div" | "p";
}

/**
 * The single shell Notice component: every state banner, read-failure notice, warning, and ignored-query notice
 * renders through this shape with tone, optional source/time metadata, and next action.
 */
export function noticeBox(input: NoticeInput): string {
  const role = input.tone === "bad" ? "alert" : "status";
  const cls =
    input.exactClass === true && input.className !== undefined && input.className !== ""
      ? input.className
      : `banner notice notice-${input.tone}${input.className ? ` ${input.className}` : ""}`;
  const heading = input.heading === undefined ? "" : `<strong class="notice-head">${escHtml(input.heading)}</strong> `;
  const metaParts: string[] = [];
  if (input.source !== undefined && input.source !== "") metaParts.push(escHtml(input.source));
  const when = input.at ?? input.time;
  if (when !== undefined && when !== "") metaParts.push(escHtml(when));
  const meta = metaParts.length === 0 ? "" : ` <span class="notice-meta">${metaParts.join(" · ")}</span>`;
  const next =
    input.next === undefined
      ? ""
      : ` <a class="notice-next" href="${escHtml(input.next.href)}">${escHtml(input.next.label)}</a>`;
  const attrs = input.attrs ?? "";
  const inner = `${heading}${input.messageHtml}${meta}${next}`;
  if (input.tag === "p") {
    return `<p class="${escHtml(cls)}" data-notice="${input.tone}" role="${role}"${attrs}>${inner}</p>`;
  }
  return `<div class="${escHtml(cls)}" data-notice="${input.tone}" role="${role}"${attrs}><p>${inner}</p></div>`;
}

export interface ErrorCardInput {
  readonly status: number;
  readonly title: string;
  readonly cause: string;
  readonly back: { readonly href: string; readonly label: string };
  readonly commandHtml?: string;
  readonly detailCode?: string;
}

/** The single console error card shape for 400/403/404/405/409/413/415/422/500/503 responses. */
export function errorCard(input: ErrorCardInput): string {
  const command = input.commandHtml === undefined || input.commandHtml === "" ? "" : `<p>${input.commandHtml}</p>`;
  const support =
    input.detailCode === undefined || input.detailCode === ""
      ? ""
      : supportFold({ summary: "For support", code: input.detailCode });
  return `<div class="card error-card" data-error-page data-error-status="${input.status}"><h1>${escHtml(input.title)}</h1><p class="error-cause">${escHtml(input.cause)}</p>${command}${support}<p class="error-back"><a href="${escHtml(input.back.href)}">${escHtml(input.back.label)}</a></p></div>`;
}

export interface EmptyStateInput {
  readonly heading?: string;
  readonly what: string;
  readonly next?: { readonly href: string; readonly label: string };
  readonly secondary?: { readonly href: string; readonly label: string };
  readonly tone?: "neutral" | "unread";
}

/** The single EmptyState component: explains what will appear, when, and offers a clear way forward. */
export function emptyState(input: EmptyStateInput): string {
  const cls = input.tone === "unread" ? "card empty-state unread" : "card empty-state";
  const head = input.heading === undefined ? "" : `<h2>${escHtml(input.heading)}</h2>`;
  const actions: string[] = [];
  if (input.next !== undefined) {
    actions.push(`<a class="button" href="${escHtml(input.next.href)}">${escHtml(input.next.label)}</a>`);
  }
  if (input.secondary !== undefined) {
    actions.push(`<a href="${escHtml(input.secondary.href)}">${escHtml(input.secondary.label)}</a>`);
  }
  const actHtml = actions.length === 0 ? "" : `<p class="button-row">${actions.join("")}</p>`;
  return `<section class="${cls}" data-empty-state>${head}<p>${escHtml(input.what)}</p>${actHtml}</section>`;
}

export interface SupportFoldInput {
  readonly summary?: string;
  readonly code: string;
  readonly detail?: string;
  readonly copyLabel?: string;
}

/** Moves machine codes and technical identifiers out of owner prose into a single copyable support fold. */
export function supportFold(input: SupportFoldInput): string {
  const summary = input.summary ?? "For support";
  const copyLabel = input.copyLabel ?? "Copy";
  const detail =
    input.detail === undefined || input.detail === "" ? "" : `<p class="muted">${escHtml(input.detail)}</p>`;
  return `<details class="fold support-fold" data-support-fold><summary>${escHtml(summary)}</summary>${detail}<p class="support-code"><code>${escHtml(input.code)}</code> <button type="button" data-copy>${escHtml(copyLabel)}</button></p></details>`;
}

export interface StatTileInput {
  readonly valueHtml: string;
  readonly label: string;
  readonly href?: string;
  readonly valueClass?: string;
}

/** Canonical KPI stat tile using existing .card.stat classes, keeping the visible count in its accessible name. */
export function statTile(input: StatTileInput): string {
  const cls = input.valueClass ? ` ${escHtml(input.valueClass)}` : "";
  const inner = `<div class="n${cls}">${input.valueHtml}</div><div class="l">${escHtml(input.label)}</div>`;
  if (input.href !== undefined) {
    return `<a class="card stat" href="${escHtml(input.href)}">${inner}</a>`;
  }
  return `<div class="card stat">${inner}</div>`;
}

/** Canonical status pill using existing .status-pill classes. */
export function statusPill(label: string, tone: PillTone): string {
  const toneClass = tone === "neutral" ? "" : ` ${tone}`;
  return `<span class="status-pill${toneClass}">${escHtml(label)}</span>`;
}

export interface ViewTabItem {
  readonly href: string;
  readonly label: string;
  readonly active: boolean;
}

/** Canonical view switcher tabs using existing .views / .view classes. */
export function viewTabs(ariaLabel: string, items: readonly ViewTabItem[]): string {
  const links = items
    .map(
      (item) =>
        `<a class="view" href="${escHtml(item.href)}"${item.active ? ' aria-current="page"' : ""}>${escHtml(item.label)}</a>`,
    )
    .join("");
  return `<nav class="views" aria-label="${escHtml(ariaLabel)}" data-view-tabs>${links}</nav>`;
}

/** Canonical callout / notice container using existing notice/warn classes. */
export function calloutBox(bodyHtml: string, tone: CalloutTone = "info", attrs = ""): string {
  const cls = tone === "info" ? "notice" : tone === "warn" ? "warn" : "warn bad";
  return `<div class="${cls}" role="status"${attrs}>${bodyHtml}</div>`;
}

export interface DataTableColumn {
  readonly label: string;
  readonly numeric?: boolean;
}

export interface DataTableRow {
  readonly cells: readonly string[];
  readonly rowHeader?: boolean;
}

export interface DataTableInput {
  readonly caption?: string;
  readonly className?: string;
  readonly columns: readonly DataTableColumn[];
  readonly rows: readonly DataTableRow[];
}

/** Canonical accessible data table with scoped column headers for every column inside a horizontal scroll wrapper. */
export function dataTable(input: DataTableInput): string {
  const cls = input.className ? ` class="${escHtml(input.className)}"` : "";
  const cap = input.caption === undefined ? "" : `<caption>${escHtml(input.caption)}</caption>`;
  const head = input.columns
    .map((col) => `<th scope="col"${col.numeric ? ' class="num"' : ""}>${escHtml(col.label)}</th>`)
    .join("");
  const body = input.rows
    .map((row) => {
      const tds = row.cells
        .map((cell, i) => {
          const num = input.columns[i]?.numeric ? ' class="num"' : "";
          if (i === 0 && row.rowHeader === true) return `<th scope="row">${cell}</th>`;
          return `<td${num}>${cell}</td>`;
        })
        .join("");
      return `<tr>${tds}</tr>`;
    })
    .join("");
  return `<div class="scroll"><table${cls}>${cap}<thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/** Link with an explicit accessible name when short visible text would be ambiguous out of context. */
export function namedLink(href: string, label: string, accessibleName?: string, className?: string): string {
  const cls = className ? ` class="${escHtml(className)}"` : "";
  const aria = accessibleName ? ` aria-label="${escHtml(accessibleName)}"` : "";
  return `<a href="${escHtml(href)}"${cls}${aria}>${escHtml(label)}</a>`;
}

/** Join non-empty parts with a separator so an empty slot never leaves orphan punctuation. */
export function joinParts(parts: readonly (string | null | undefined)[], sep = " · "): string {
  return parts
    .map((p) => (p ?? "").trim())
    .filter((p) => p.length > 0)
    .join(sep);
}

/** Grammatically matched singular/plural count string (never "All 1 reads completed"). */
export function pluralize(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

export interface InlineCopyInput {
  readonly shortText: string;
  readonly fullValue: string;
  readonly copyAttr: string;
  readonly copyFrom?: string;
  readonly ariaLabel: string;
  readonly buttonText?: string;
  readonly tag?: "code" | "span";
}

/** Compact single-line value + Copy button for table cells so copying fingerprints never doubles row heights. */
export function inlineCopyCell(input: InlineCopyInput): string {
  const tag = input.tag ?? "span";
  const cls = tag === "span" ? ' class="mono"' : "";
  const idAttr = input.copyFrom === undefined ? "" : ` id="${escHtml(input.copyFrom)}"`;
  const fromAttr = input.copyFrom === undefined ? "" : ` data-copy-from="${escHtml(input.copyFrom)}"`;
  return `<span class="copy-inline"><${tag}${cls} title="${escHtml(input.fullValue)}">${escHtml(input.shortText)}</${tag}><input type="text" readonly tabindex="-1" aria-hidden="true" class="sr-only"${idAttr} value="${escHtml(input.fullValue)}"><button type="button" class="copy-inline-btn" data-copy="${escHtml(input.copyAttr)}"${fromAttr} aria-label="${escHtml(input.ariaLabel)}">${escHtml(input.buttonText ?? "Copy")}</button></span>`;
}
