import { displayNameOf } from "../../normalise/handles.js";
import { errorInfo } from "../../obs/errors.js";
import { displayName, escHtml, untrustedHtml } from "../../render/escape.js";
import { messagePage, shell } from "../html.js";
import { html, redirect } from "../http.js";
import type { ProductEntry, WhereAnswer } from "../model/vuln-detail.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { REPORTED_BY_WORD, WHERE_WORDS } from "../words/vuln-detail.js";
import { ECOSYSTEM_WORD, KIND_WORD, VULN_PAGE_WORDS } from "../words/vulns.js";
import { dateTimeWords } from "../words/when.js";
import { advisoryIdOf } from "./vuln-advisory.js";
import { subjectHtml } from "./vuln-links.js";
import { heldBy, readVulnState } from "./vuln-read.js";

// "Where do we run...?", /vulnerabilities/where, and the search box that leads to it and to the advisory page.

const ROWS = 200;
const LINKED_PRODUCTS = 12;
const PRODUCT_KEY = /^p-[0-9a-f]{32}$/;
export const SEARCH_PATH = "/vulnerabilities/search";
export const WHERE_PATH = "/vulnerabilities/where";

/** The search form: an advisory id, and a link to the product picker. It is a GET and carries no secret. */
export function searchForm(): string {
  const W = WHERE_WORDS;
  return `<form method="get" action="${SEARCH_PATH}" class="vsearch" role="search"><label>${escHtml(W.search_label)} <input type="text" name="q" maxlength="64" autocomplete="off" spellcheck="false" placeholder="CVE-2026-12345"></label> <button type="submit">${escHtml(W.go)}</button> <a href="${WHERE_PATH}">${escHtml(W.title)}</a></form><p class="muted">${escHtml(W.search_hint)}</p>`;
}

function waitingSearch(product: boolean, sentence: string): string {
  const hint = product ? "Choose a product" : "CVE-2026-12345";
  const label = product ? "Product" : "Advisory ID";
  const when = product ? WHERE_WORDS.product_waiting : WHERE_WORDS.advisory_waiting;
  return `<section class="card"><div class="vsearch" role="search"><label>${label} <input type="search" placeholder="${hint}" disabled aria-describedby="search-ready"></label> <button type="button" disabled>${product ? "Show where" : "Find"}</button></div>
  <p id="search-ready">${escHtml(when)}</p><p class="muted">${escHtml(sentence)}</p></section>`;
}

async function searchState(ctx: RequestContext) {
  const state = await readVulnState(ctx).catch(() => null);
  if (state === null || state.kind === "model") return null;
  const held = heldBy(state, ctx.now.getTime());
  if (held?.kind === "said")
    return { kind: state.kind === "unmatched" ? ("pending" as const) : ("unread" as const), sentence: held.sentence };
  return { kind: "first_run" as const };
}

function optionText(p: ProductEntry): string {
  const eco = p.ecosystem === "platform" ? "platform" : (ECOSYSTEM_WORD[p.ecosystem] ?? "other software");
  return `${displayName(displayNameOf(p.label))} (${eco}, ${p.resources.toLocaleString("en-US")})`;
}

function picker(products: readonly ProductEntry[], current: string | null): string {
  const W = WHERE_WORDS;
  const opts = products
    .map(
      (p) =>
        `<option value="${escHtml(p.key)}"${p.key === current ? " selected" : ""}>${escHtml(optionText(p))}</option>`,
    )
    .join("");
  return `<form method="get" action="${WHERE_PATH}" class="vpick"><label>${escHtml(W.picker)} <select name="p">${opts}</select></label> <button type="submit">${escHtml(W.pick)}</button></form>`;
}

/** The widest-run products as plain links, so the answer is one click without the picker (and in a page with no script). */
function productLinks(products: readonly ProductEntry[]): string {
  const links = products
    .slice(0, LINKED_PRODUCTS)
    .map((p) => `<li><a href="${WHERE_PATH}?p=${escHtml(p.key)}">${untrustedHtml(p.label)}</a></li>`)
    .join("");
  return links === "" ? "" : `<ul class="vproducts">${links}</ul>`;
}

function answerSection(a: WhereAnswer): string {
  const W = WHERE_WORDS;
  const rows = a.rows
    .slice(0, ROWS)
    .map((r) => {
      const name =
        r.handle === null
          ? subjectHtml(r.name)
          : `<a href="/vulnerabilities/r/${escHtml(r.handle)}">${subjectHtml(r.name)}</a>`;
      return `<tr><td data-label="${W.head_what}">${name}</td><td data-label="${W.head_kind}">${escHtml(KIND_WORD[r.kind])}</td><td data-label="${W.head_version}">${r.version === "" ? "" : untrustedHtml(r.version)}</td><td data-label="${W.head_by}">${escHtml(REPORTED_BY_WORD[r.reported_by] ?? "another source")}</td><td data-label="${W.head_matches}">${r.matched.toLocaleString("en-US")}</td></tr>`;
    })
    .join("");
  const table =
    a.rows.length === 0
      ? `<p class="empty-line">${escHtml(W.empty)}</p>`
      : `<table class="vtbl"><thead><tr><th>${W.head_what}</th><th>${W.head_kind}</th><th>${W.head_version}</th><th>${W.head_by}</th><th>${W.head_matches}</th></tr></thead><tbody>${rows}</tbody></table>${a.rows.length > ROWS ? `<p class="muted">${escHtml(W.more(a.rows.length - ROWS))}</p>` : ""}`;
  const unread = a.unread > 0 ? `<p class="warn">${escHtml(W.unread(a.unread))}</p>` : "";
  return `<section class="card" id="where"><h2>${untrustedHtml(a.product.label)}</h2><p>${escHtml(W.count(a.rows.length))}</p>${unread}${table}</section>`;
}

export type WhereState =
  | { readonly kind: "first_run" }
  | { readonly kind: "pending"; readonly sentence: string }
  | { readonly kind: "unread"; readonly sentence?: string; readonly answer?: WhereAnswer }
  | { readonly kind: "unknown_product" }
  | {
      readonly kind: "products";
      readonly products: readonly ProductEntry[];
      readonly answer: WhereAnswer | null;
      readonly warning?: string;
    };

export function whereBody(state: WhereState, current: string | null): string {
  const W = WHERE_WORDS;
  const head = `<h1>${escHtml(W.title)}</h1><p class="lede">${escHtml(W.lede)}</p>`;
  const back = `<p><a class="quiet-link" href="/vulnerabilities">${escHtml(VULN_PAGE_WORDS.title)}</a></p>`;
  if (
    state.kind === "pending" ||
    state.kind === "first_run" ||
    (state.kind === "products" && state.products.length === 0 && state.answer === null && state.warning === undefined)
  )
    return `<h1>${escHtml(W.title)}</h1>${waitingSearch(true, state.kind === "pending" ? state.sentence : state.kind === "first_run" ? W.first_run : W.no_products)}${back}`;
  const retry = `<a href="${WHERE_PATH}${current === null ? "" : `?p=${escHtml(current)}`}">Retry inventory</a>`;
  if (state.kind === "unread")
    return `${head}<section class="card"><p class="warn">${escHtml(state.sentence ?? W.no_inventory)} ${retry}</p></section>${state.answer === undefined ? "" : answerSection(state.answer)}${back}`;
  const unknown = state.kind === "unknown_product" ? `<p class="warn">${escHtml(W.unknown_product)}</p>` : "";
  if (state.kind === "unknown_product") return `${head}${unknown}${back}`;
  return [
    head,
    picker(state.products, current),
    productLinks(state.products),
    state.warning !== undefined
      ? `<p class="warn">${escHtml(state.warning)} ${retry}</p>`
      : state.answer === null
        ? `<p class="muted">${escHtml(W.none_picked)}</p>`
        : answerSection(state.answer),
    back,
  ].join("");
}

async function whereState(ctx: RequestContext, key: string | null): Promise<WhereState> {
  // A scan that matched nothing, or a match that could not be read, is said in the state's own sentence before this
  // page's reader is asked: that reader cannot tell either from a failed read.
  const held = await searchState(ctx);
  if (held !== null && held.kind !== "first_run") return held;
  const reader = ctx.deps.vulnDetail;
  if (reader === undefined) return { kind: "first_run" };
  const at = dateTimeWords(ctx.now.getTime());
  const fail = (error: unknown): undefined => {
    ctx.deps.log.debug("console.read.failed", { read: "vuln_where", error: errorInfo(error) });
    return undefined;
  };
  const [products, answer] = await Promise.all([
    reader.products().catch(fail),
    key === null ? null : reader.where(key).catch(fail),
  ]);
  if (products === undefined) {
    return { kind: "unread", sentence: WHERE_WORDS.inventory_failed(at), ...(answer == null ? {} : { answer }) };
  }
  if (products === null) {
    if (answer === undefined) return { kind: "unread", sentence: WHERE_WORDS.product_failed(at) };
    return answer === null ? { kind: "first_run" } : { kind: "products", products: [], answer };
  }
  if (answer === undefined)
    return { kind: "products", products, answer: null, warning: WHERE_WORDS.product_failed(at) };
  if (key !== null && answer === null) return { kind: "unknown_product" };
  return { kind: "products", products, answer };
}

async function whereRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const asked = ctx.req.query.get("p");
  // A key outside the grammar is no product at all; the reader is never asked.
  const key = asked !== null && PRODUCT_KEY.test(asked) ? asked : null;
  const state: WhereState = asked !== null && key === null ? { kind: "unknown_product" } : await whereState(ctx, key);
  return html(
    200,
    shell({
      title: WHERE_WORDS.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "vulns",
      body: whereBody(state, key),
    }),
  );
}

async function searchRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const q = ctx.req.query.get("q");
  const p = ctx.req.query.get("p");
  if (p !== null && p !== "") {
    return PRODUCT_KEY.test(p)
      ? redirect(`${WHERE_PATH}?p=${p}`)
      : messagePage(ctx, 400, "Not searched", WHERE_WORDS.refused, {
          href: "/vulnerabilities",
          label: VULN_PAGE_WORDS.title,
        });
  }
  if (q === null || q.trim() === "") {
    const state = await searchState(ctx);
    const title = "Search advisories";
    const body =
      state === null && ctx.deps.vulnDetail !== undefined
        ? searchForm()
        : waitingSearch(false, state?.sentence ?? VULN_PAGE_WORDS.first_run);
    return html(
      200,
      shell({
        title,
        nonce: ctx.nonce,
        instance: ctx.deps.config.config.instance_id,
        role: ctx.role,
        active: "vulns",
        body: `<h1>${title}</h1>${body}<p><a class="quiet-link" href="/vulnerabilities">Vulnerabilities</a></p>`,
      }),
    );
  }
  const id = advisoryIdOf(q);
  if (id === null) {
    return messagePage(ctx, 400, "Not searched", WHERE_WORDS.refused, {
      href: "/vulnerabilities",
      label: VULN_PAGE_WORDS.title,
    });
  }
  return redirect(`/vulnerabilities/a/${id}`);
}

export const INVENTORY_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/vulnerabilities\/where$/,
    template: "/vulnerabilities/where",
    role: "viewer",
    handle: whereRoute,
  },
  {
    method: "GET",
    pattern: /^\/vulnerabilities\/search$/,
    template: "/vulnerabilities/search",
    role: "viewer",
    handle: searchRoute,
  },
];
