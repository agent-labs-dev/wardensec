import { readFileSync } from "node:fs";
import { z } from "zod";
import { STACK_EXECUTION_TOKEN, stackExecutionMarkdown } from "../../footprint/who-can-change.js";
import { REINSTALL_RETENTION } from "../../model/recovery-words.js";
import { escHtml } from "../../render/escape.js";
import { RUNBOOK_ID_PATTERN, runbookHref } from "../../rules/selfcodes/index.js";
import { consolePageHref, messagePage, type NavKey, shell } from "../html.js";
import { html } from "../http.js";
import { commandSnippet, OPERATOR_SESSION } from "../terminal-command.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { ALERTS_WORDS } from "../words/alerts.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { PARAMS_WORDS as SWITCH_WORDS } from "../words/params.js";
import { PASSKEY_RECOVERY_TOKEN, passkeyRecoveryWords } from "../words/passkeys.js";
import { RUNBOOK_WORDS } from "../words/runbook.js";
import { runbookMarkdown } from "../words/runbook-hosting.js";
import { readFold } from "./ledger.js";

// The console serves the runbooks.

export { RUNBOOK_ID_PATTERN };
export const INDEX_ID = "index";

const Page = z.strictObject({
  id: z.string().regex(RUNBOOK_ID_PATTERN),
  title: z.string().min(1).max(200),
  markdown: z.string().max(256 * 1024),
});
export const RunbookBook = z.strictObject({
  v: z.literal(1),
  sha256: z.string().regex(/^[0-9a-f]{64}$/),
  pages: z.array(Page).min(1).max(512),
});
export type RunbookBook = z.infer<typeof RunbookBook>;

/** Where the console finds the book: a function so a missing or broken file is "not in this build", never a crash. */
export type RunbookSource = () => RunbookBook | null;

/** The path a runbook has on this console. The id is checked: anything else has no path. */
export const runbookPath = runbookHref;

/** The book as the build wrote it, read once and strictly; null for a missing file or a file of the wrong shape. */
export function runbooksFromFile(path: string | URL): RunbookSource {
  let cached: RunbookBook | null | undefined;
  return () => {
    if (cached !== undefined) return cached;
    try {
      const parsed = RunbookBook.safeParse(JSON.parse(readFileSync(path, "utf8")));
      if (parsed.success) {
        for (const page of parsed.data.pages) runbookMarkdown(page.markdown, "ecs");
      }
      cached = parsed.success ? parsed.data : null;
    } catch {
      cached = null;
    }
    return cached;
  };
}

// ---- the Markdown reader ----

const HTTPS_LINK = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?(?:\/[A-Za-z0-9._~%/-]*)?$/;
const PAGE_LINK = /^([A-Za-z0-9][A-Za-z0-9-]{0,63})\.md$/;
// The pages of this console a runbook may send a reader to, as the navigation names them, with an optional anchor.
export const CONSOLE_LINK_PAGES = [
  "now",
  "cases",
  "posture",
  "findings",
  "agents",
  "runs",
  "ledger",
  "settings",
  "install",
  "defend",
] as const satisfies readonly NavKey[];
export const CONSOLE_LINK_PATHS: readonly string[] = Object.freeze(
  CONSOLE_LINK_PAGES.map((key) => {
    const href = consolePageHref(key);
    if (href === undefined || !/^\/[a-z]*$/.test(href)) throw new Error(`console link has no navigation page: ${key}`);
    return href;
  }),
);
export const CONSOLE_LINK = new RegExp(`^(${CONSOLE_LINK_PATHS.join("|")})(#[a-z0-9][a-z0-9_-]{0,63})?$`);

type Has = (id: string) => boolean;

function linkTarget(target: string, has: Has): { href: string; external: boolean } | null {
  const page = PAGE_LINK.exec(target);
  if (page?.[1] !== undefined) {
    const id = page[1] === "README" ? INDEX_ID : page[1];
    return has(id) ? { href: `/runbooks/${id}`, external: false } : null;
  }
  if (CONSOLE_LINK.test(target)) return { href: target, external: false };
  return HTTPS_LINK.test(target) ? { href: target, external: true } : null;
}

const SHELL_TOOL =
  /^(?:warden|aws|kubectl|helm|do|curl|chronyc|eksctl|docker|jq|openssl|git|npm|npx|sudo|cat|chmod|dig|sha256sum)\s+\S/;

const retainedCheck = "warden footprint --after-uninstall";
function instructionSession(command: string, writes: boolean): string {
  if (writes && /\b(kubectl|helm|eksctl)\s/.test(command)) return RUNBOOK_WORDS.kube_admin;
  if (/^(?:kubectl|helm)\s/.test(command)) return writes ? RUNBOOK_WORDS.kube_admin : RUNBOOK_WORDS.kube_reader;
  if (command.startsWith("aws ")) return writes ? OPERATOR_SESSION : RUNBOOK_WORDS.aws_reader;
  if (!command.startsWith("warden "))
    return !writes
      ? RUNBOOK_WORDS.local_reader
      : /\b(?:kubectl|helm|eksctl)\s/.test(command)
        ? RUNBOOK_WORDS.kube_admin
        : OPERATOR_SESSION;
  if (/^warden alerts confirm\b/.test(command)) return ALERTS_WORDS.confirm_command_session;
  if (/^warden edge (stop|start)\b/.test(command)) return SWITCH_WORDS.switch_approver;
  if (/^warden authority (show|verify) .*--from\b/.test(command)) return RUNBOOK_WORDS.export_reader;
  if (
    /^warden (?:authority (?:export|show|verify)|verify --(?:defend|ledger)|defend undo --print|license$)/.test(command)
  )
    return LEDGER_WORDS.export_session;
  if (/^warden authority (sign-offline|submit)\b/.test(command)) return SWITCH_WORDS.switch_approver;
  if (command.includes(" org ") && command.includes("--admin-door")) return RUNBOOK_WORDS.management_session;
  if (command === retainedCheck) return OPERATOR_SESSION;
  if (/^warden (show|verify --chain|footprint|cluster preflight)\b/.test(command)) return RUNBOOK_WORDS.analyst_session;
  return OPERATOR_SESSION;
}

// An operation name in prose, without a target or arguments, is a reference.
// Only known read verbs get a reader identity, even when nested in a shell script.
const OPERATION_ONLY = /^(?:aws \S+ \S+|kubectl (?:edit|delete|auth can-i))$/;
const AWS_READ =
  /^(?:iam generate-service-last-accessed-details|cloudformation detect-stack-drift|\S+\s+(?:(?:get|list|describe|head)-[\w-]+|lookup-events|filter-log-events|simulate-principal-policy|ls|tail|wait))(?:\s|$)/;
const KUBE_READ =
  /^(?:(?:-n|--namespace|--context|--kubeconfig)\s+\S+\s+|--(?:namespace|context|kubeconfig)=\S+\s+)*(?:get|describe|logs|top|version|cluster-info|rollout status|config current-context)(?:\s|$)/;
const HELM_READ = /^(?:list|get|history|status|show|version)(?:\s|$)/;
const stdoutDownload = /^s3 cp (?:"s3:\/\/[^"]+"|'s3:\/\/[^']+'|s3:\/\/\S+) -$/;
// Classify only simple commands and read pipelines. Quotes and template
// fields contain data, not operators. Complex shell control flow, redirection
// and substitutions require an administrator, even behind a read-only verb.
function readPipeline(text: string): string[] | null {
  const units: string[] = [];
  let start = 0;
  let quote = "";
  // Clock arithmetic used for CloudWatch's start time contains no input.
  const command = text.replace(/\\\n\s*/g, " ").replace(/\$\(\(\s*\(\$\(date \+%s\) - \d+\) \* 1000\s*\)\)/g, "0");
  for (let i = 0; i < command.length; i++) {
    const c = command.charAt(i);
    if (quote !== "'" && c === "\\") {
      i++;
      continue;
    }
    if (quote !== "'" && (c === "`" || command.startsWith("$(", i))) return null;
    if (quote) {
      if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    if (c === "<") {
      const field = /^<[\w][^<>\n()]*>/.exec(command.slice(i));
      if (!field) return null;
      i += field[0].length - 1;
      continue;
    }
    if (c === "|" && command[i + 1] !== "|") {
      units.push(command.slice(start, i).trim());
      start = i + 1;
    } else if ("|&;>()\n".includes(c)) return null;
  }
  if (quote) return null;
  return [...units, command.slice(start).trim()];
}
function instructionWrites(text: string): boolean {
  if (/# WRITES\b/.test(text)) return true;
  const pipeline = readPipeline(text);
  if (pipeline === null) return true;
  return pipeline.some((unit) => {
    if (unit.startsWith("aws ")) {
      const tail = unit.slice(4).trimStart();
      return !AWS_READ.test(tail) && !stdoutDownload.test(tail);
    }
    if (unit.startsWith("kubectl ")) return !KUBE_READ.test(unit.slice(8).trimStart());
    if (unit.startsWith("helm ")) return !HELM_READ.test(unit.slice(5).trimStart());
    return !/^(?:(?:warden|jq|dig|sha256sum|chronyc|cat|grep|tail|head|sort|cut|wc|tr)\s+|npm run (?:check:names|capabilities)\b|sed -n )/.test(
      unit,
    );
  });
}

function runbookInputs(command: string): string {
  if (/^warden show$/.test(command)) return command + " <finding_id>";
  if (/^warden alerts confirm$/.test(command)) return command + " --url-file <file>";
  if (/^warden defend undo --print$/.test(command)) return command + " <act12>";
  return command;
}

function runbookCommand(text: string, markedWrite = false, collect?: (snippet: string) => string): string | null {
  const prose = collect !== undefined;
  if (!SHELL_TOOL.test(text) && (prose || !/\b(?:aws|kubectl|helm)\s/.test(text))) return null;
  if (/^warden edge$/.test(text)) return escHtml(RUNBOOK_WORDS.edge_group);
  const [raw, comment] = text.split(/\s+# /, 2);
  if (!raw) return null;
  if (prose && OPERATION_ONLY.test(raw)) return `<span class="mono">${escHtml(raw)}</span>`;
  const writes = markedWrite || /\bWRITES\b/.test(comment ?? "") || instructionWrites(raw);
  const command = runbookInputs(raw);
  const hint = command !== raw || /<[^<>\n]+>|\$[A-Z_]/.test(raw) ? ` ${RUNBOOK_WORDS.template}` : "";
  const snippet =
    commandSnippet(command, instructionSession(raw, writes) + hint, writes ? RUNBOOK_WORDS.write_warning : "", true) +
    (comment ? ` <span class="muted">${escHtml(comment)}</span>` : "");
  return collect ? collect(snippet) : snippet;
}

function fencedCommands(body: string[]): string {
  // Preserve shell setup, function definitions and loops as a unit. Never split a write from its preconditions.
  const loop = body.findIndex((line) => /^for /.test(line));
  if (loop > 0) return fencedCommands(body.slice(0, loop)) + fencedCommands(body.slice(loop));
  if (body.some((line) => /^(?:for |umask |[A-Za-z_][\w]*=|\w+\(\))/.test(line))) {
    const script = body.join("\n");
    const writes = instructionWrites(script);
    // A single script can write AWS and only read Kubernetes, or vice versa.
    const session =
      ["aws ", "kubectl ", "helm "]
        .flatMap((tool) => {
          const commands = body.filter((line) => line.includes(tool));
          return commands.length
            ? [instructionSession(tool, writes && (/# WRITES\b/.test(script) || commands.some(instructionWrites)))]
            : [];
        })
        .join(" ") || instructionSession(script, writes);
    return commandSnippet(
      script,
      session + " " + RUNBOOK_WORDS.template,
      writes ? RUNBOOK_WORDS.write_warning : "",
      true,
    );
  }
  const lines: string[] = [];
  const block: string[] = [];
  let markedWrite = false;
  const flush = () => {
    if (block.length) lines.push(`<pre><code>${escHtml(block.join("\n"))}</code></pre>`);
    block.length = 0;
  };
  for (let i = 0; i < body.length; i++) {
    let line = body[i] ?? "";
    if (/^\s*# WRITES\b/.test(line)) {
      markedWrite = true;
      flush();
      lines.push(`<p class="warn">${escHtml(line.trim().slice(2))}</p>`);
      continue;
    }
    if (!SHELL_TOOL.test(line.trim()) && !/\b(?:aws|kubectl|helm)\s/.test(line)) {
      block.push(line);
      continue;
    }
    while (
      (line.trimEnd().endsWith("|") || line.trimEnd().endsWith("\\") || /^\s*\|/.test(body[i + 1] ?? "")) &&
      i + 1 < body.length
    )
      line += "\n" + body[++i];
    flush();
    lines.push(runbookCommand(line.trim(), markedWrite) ?? "");
  }
  flush();
  return lines.join("");
}

// Collect commands for the enclosing paragraph, cell or list item, including those inside emphasis.
function inlineText(text: string, has: Has, links: boolean, commands: string[]): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "`") {
      const end = text.indexOf("`", i + 1);
      if (end > i + 1) {
        const value = text.slice(i + 1, end);
        const action = links
          ? runbookCommand(value, false, (snippet) => {
              commands.push(snippet);
              return `${i === 0 ? "Command" : "command"} ${commands.length}`;
            })
          : null;
        out += action ?? `<code>${escHtml(value)}</code>`;
        i = end + 1;
        continue;
      }
    } else if (c === "*" && text.startsWith("**", i)) {
      const end = text.indexOf("**", i + 2);
      if (end > i + 2) {
        out += `<strong>${inlineText(text.slice(i + 2, end), has, links, commands)}</strong>`;
        i = end + 2;
        continue;
      }
    } else if (c === "[" && links) {
      const m = /^\[((?:[^\]`]|`[^`]*`)+)\]\(([^)\s]+)\)/.exec(text.slice(i));
      if (m?.[1] !== undefined && m[2] !== undefined) {
        const to = linkTarget(m[2], has);
        const label = inlineText(m[1], has, false, commands);
        out +=
          to === null
            ? label
            : `<a href="${escHtml(to.href)}"${to.external ? ' rel="noopener noreferrer"' : ""}>${label}</a>`;
        i += m[0].length;
        continue;
      }
    }
    out += escHtml(c ?? "");
    i += 1;
  }
  return out;
}

export function inline(text: string, has: Has, links = true, wrap = (html: string) => html): string {
  const commands: string[] = [];
  const prose = inlineText(text, has, links, commands);
  if (!commands.length) return wrap(prose);
  const description =
    commands.length === 1
      ? prose.replace(/([Cc])ommand 1\b/, (_, first) => (first === "C" ? "The command below" : "the command below"))
      : prose;
  const blocks = commands.map((command, i) =>
    commands.length === 1 ? command : `<strong>Command ${i + 1}</strong>${command}`,
  );
  return wrap(description) + blocks.join("");
}

function cells(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let tick = false;
  const body = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  for (let i = 0; i < body.length; i++) {
    const c = body[i] as string;
    if (c === "\\" && body[i + 1] === "|") {
      cur += "|";
      i += 1;
    } else if (c === "`") {
      tick = !tick;
      cur += c;
    } else if (c === "|" && !tick) {
      out.push(cur.trim());
      cur = "";
    } else cur += c;
  }
  out.push(cur.trim());
  return out;
}

const isRule = (l: string): boolean => /^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l) && l.includes("-");
const BLOCK_START = /^(#{1,6} |[-*] |\d+\. |> |\||```|<details>$|<\/details>$)/;
const SUMMARY = /^<summary>([^<>]{1,120})<\/summary>$/;
const HEADING_ANCHORS: Readonly<Record<string, string>> = Object.freeze({
  RUN_STOPPED: "run-stopped",
  "The health verdict could not be read": "the-health-verdict-could-not-be-read",
});

function headingSlug(raw: string, used: Set<string>): string {
  const fixed = HEADING_ANCHORS[raw];
  const base =
    fixed ??
    raw
      .toLowerCase()
      .replaceAll(/`+/g, "")
      .replaceAll(/[^a-z0-9]+/g, "-")
      .replaceAll(/^-|-$/g, "");
  if (base === "") return "";
  if (!used.has(base)) {
    used.add(base);
    return base;
  }
  let n = 2;
  while (used.has(`${base}-${n}`)) n += 1;
  const dedup = `${base}-${n}`;
  used.add(dedup);
  return dedup;
}

/** Markdown to HTML. Pure, total, and safe: every character of the input is escaped before it is markup. */
export function markdownHtml(md: string, has: Has, anchorAllHeadings = false, usedAnchors = new Set<string>()): string {
  const lines = md.replace(/\r\n?/g, "\n").split("\n");
  const out: string[] = [];
  let i = 0;
  // The shared recovery instruction is plain text in the CLI and the
  // book. Give its fixed command the same markup as a code span here.
  const retained = REINSTALL_RETENTION.replace(retainedCheck, "`" + retainedCheck + "`");
  const span = (t: string, wrap?: (html: string) => string) =>
    inline(t.replaceAll(REINSTALL_RETENTION, retained), has, true, wrap);
  const paragraph = (html: string) => `<p>${html}</p>`;
  while (i < lines.length) {
    const line = lines[i] as string;
    if (line.trim() === "") {
      i += 1;
      continue;
    }
    if (line.trim() === "<details>") {
      const summary = SUMMARY.exec((lines[i + 1] ?? "").trim());
      let end = i + 2;
      while (summary !== null && end < lines.length && (lines[end] as string).trim() !== "</details>") end += 1;
      if (summary?.[1] !== undefined && end < lines.length) {
        const inner = markdownHtml(lines.slice(i + 2, end).join("\n"), has, anchorAllHeadings, usedAnchors);
        out.push(`<details><summary>${escHtml(summary[1])}</summary>${inner}</details>`);
        i = end + 1;
        continue;
      }
    }
    if (line.startsWith("```")) {
      const body: string[] = [];
      i += 1;
      while (i < lines.length && !(lines[i] as string).startsWith("```")) body.push(lines[i++] as string);
      i += 1;
      out.push(fencedCommands(body));
      continue;
    }
    const h = /^(#{1,6}) (.+?)\s*#*\s*$/.exec(line);
    if (h?.[1] !== undefined && h[2] !== undefined) {
      const n = Math.min(6, h[1].length);
      const id = anchorAllHeadings && n >= 2 ? headingSlug(h[2], usedAnchors) : (HEADING_ANCHORS[h[2]] ?? "");
      const anchor = id === "" ? "" : ` id="${id}"`;
      out.push(span(h[2], (html) => `<h${n}${anchor}>${html}</h${n}>`));
      i += 1;
      continue;
    }
    if (line.startsWith("|") && i + 1 < lines.length && isRule(lines[i + 1] as string)) {
      const head = cells(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && (lines[i] as string).startsWith("|")) rows.push(cells(lines[i++] as string));
      const th = head.map((c) => `<th>${span(c)}</th>`).join("");
      const tr = rows
        .map(
          (r) =>
            `<tr>${head.map((_, k) => `<td data-label="${escHtml(head[k] ?? "")}">${span(r[k] ?? "")}</td>`).join("")}</tr>`,
        )
        .join("");
      out.push(`<table><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table>`);
      continue;
    }
    if (line.startsWith("> ")) {
      const body: string[] = [];
      while (i < lines.length && (lines[i] as string).startsWith(">"))
        body.push((lines[i++] as string).replace(/^>\s?/, ""));
      out.push(`<blockquote>${span(body.join(" "), paragraph)}</blockquote>`);
      continue;
    }
    const li = /^([-*]|\d+\.) /;
    if (li.test(line)) {
      const ordered = /^\d/.test(line);
      const items: string[] = [];
      while (i < lines.length && li.test(lines[i] as string) && /^\d/.test(lines[i] as string) === ordered) {
        let item = (lines[i++] as string).replace(li, "");
        // A continuation: an indented line, or a plain line straight after, belongs to the same item.
        while (i < lines.length) {
          const next = lines[i] as string;
          if (next.trim() === "" || li.test(next) || BLOCK_START.test(next)) break;
          item += ` ${next.trim()}`;
          i += 1;
        }
        items.push(`<li>${span(item)}</li>`);
      }
      out.push(ordered ? `<ol>${items.join("")}</ol>` : `<ul>${items.join("")}</ul>`);
      continue;
    }
    const para: string[] = [];
    while (
      i < lines.length &&
      (lines[i] as string).trim() !== "" &&
      (para.length === 0 || !BLOCK_START.test(lines[i] as string))
    ) {
      para.push((lines[i++] as string).trim());
    }
    out.push(span(para.join(" "), paragraph));
  }
  return out.join("");
}

// ---- the pages ----

export { RUNBOOK_WORDS };

function page(ctx: RequestContext, status: number, title: string, body: string, crumb?: string): ConsoleResponse {
  return html(
    status,
    shell({
      title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "runbooks",
      body,
      ...(crumb === undefined ? {} : { crumb }),
    }),
  );
}

function ensureDoThisFirst(htmlBody: string): string {
  const firstHeading = /<h2[^>]*>Do this first<\/h2>/i.exec(htmlBody);
  const firstTable = htmlBody.indexOf("<table>");
  if (firstHeading !== null && (firstTable === -1 || firstHeading.index < firstTable)) return htmlBody;
  const firstOl = /<ol>([\s\S]*?)<\/ol>/.exec(htmlBody);
  const olItems =
    firstOl?.[1] !== undefined ? [...firstOl[1].matchAll(/<li>[\s\S]*?<\/li>/g)].slice(0, 5).map((m) => m[0]) : [];
  const items =
    olItems.length > 0
      ? olItems.join("")
      : RUNBOOK_WORDS.do_this_first_steps.map((s) => `<li>${escHtml(s)}</li>`).join("");
  const block = `<h2 id="do-this-first">${escHtml(RUNBOOK_WORDS.do_this_first)}</h2><ol>${items}</ol>`;
  const h1End = htmlBody.indexOf("</h1>");
  if (h1End === -1) return `${block}${htmlBody}`;
  const afterH1 = h1End + 5;
  const tail = htmlBody.slice(afterH1);
  const nextBlock = /<(?:h2|table)\b/i.exec(tail);
  const insertAt = nextBlock === null ? htmlBody.length : afterH1 + nextBlock.index;
  return `${htmlBody.slice(0, insertAt)}${block}${htmlBody.slice(insertAt)}`;
}

function foldInstalledAiParagraphs(htmlBody: string): string {
  return htmlBody.replace(
    /(<p>(?:Late meta raises the model|The agents' ceilings decide)[\s\S]*?<\/p>)/g,
    `<details><summary>${escHtml(RUNBOOK_WORDS.ai_codes_summary)}</summary>$1</details>`,
  );
}

/** The page for one id of the book, or the "no such runbook" page. Exported for the tests. */
export function runbookResponse(
  ctx: RequestContext,
  book: RunbookBook | null,
  id: string,
  recoveryWait: number | null = null,
): ConsoleResponse {
  const W = RUNBOOK_WORDS;
  if (book === null) {
    return messagePage(ctx, 503, W.absent_title, W.absent, { href: "/", label: "Back to Home" });
  }
  const hosting = ctx.deps.config.hosting ?? "eks";
  const pages = book.pages.flatMap((entry) => {
    const markdown = runbookMarkdown(entry.markdown, hosting);
    return markdown === null ? [] : [{ ...entry, markdown }];
  });
  const ids = new Set(pages.map((p) => p.id));
  const found = pages.find((p) => p.id === id);
  if (found === undefined) {
    return messagePage(ctx, 404, W.missing_title, W.missing, { href: "/runbooks", label: W.back });
  }
  const isIndex = found.id === INDEX_ID;
  let markdown = found.markdown.replaceAll(PASSKEY_RECOVERY_TOKEN, passkeyRecoveryWords(recoveryWait).join("\n\n"));
  if (markdown.includes(STACK_EXECUTION_TOKEN)) {
    markdown = markdown.replaceAll(STACK_EXECUTION_TOKEN, stackExecutionMarkdown(hosting));
  }
  const rawBody = markdownHtml(markdown, (x) => ids.has(x), !isIndex);
  const withFirst = isIndex ? rawBody : ensureDoThisFirst(rawBody);
  const body =
    !isIndex && found.id === "R-01" && ctx.deps.config.installedScanner
      ? foldInstalledAiParagraphs(withFirst)
      : withFirst;
  const back = isIndex ? "" : `<p class="muted"><a href="/runbooks">${escHtml(W.back)}</a></p>`;
  // The index's own heading is its README title; the page title is the product's word.
  const crumb = isIndex
    ? escHtml(W.title)
    : `<a href="/runbooks">${escHtml(W.title)}</a><span class="sep">›</span>${escHtml(found.id)}`;
  return page(ctx, 200, isIndex ? W.title : found.title, `<article class="runbook">${back}${body}</article>`, crumb);
}

async function serveRunbook(ctx: RequestContext, id: string): Promise<ConsoleResponse> {
  const book = ctx.deps.runbooks?.() ?? null;
  const markdown = book?.pages.find((entry) => entry.id === id)?.markdown;
  const state = markdown?.includes(PASSKEY_RECOVERY_TOKEN) ? await readFold(ctx) : null;
  return runbookResponse(ctx, book, id, state?.degraded === null ? state.recovery_lock_days : null);
}

const ID_PATTERN = "[A-Za-z0-9][A-Za-z0-9-]{0,63}";

export const RUNBOOK_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/runbooks$/,
    template: "/runbooks",
    role: "viewer",
    handle: (ctx) => serveRunbook(ctx, INDEX_ID),
  },
  {
    method: "GET",
    pattern: new RegExp(`^/runbooks/(?<id>${ID_PATTERN})$`),
    template: "/runbooks/:id",
    role: "viewer",
    handle: (ctx) => serveRunbook(ctx, ctx.params.id ?? ""),
  },
];
