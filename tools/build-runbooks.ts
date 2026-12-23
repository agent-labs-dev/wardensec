import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runbookMarkdown } from "../src/console/words/runbook-hosting.js";

// The runbooks travel inside the image.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const RUNBOOK_ID = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
export const INDEX_ID = "index";
export const PAGE_MAX_BYTES = 256 * 1024;
export const BOOK_MAX_BYTES = 2 * 1024 * 1024;

export interface RunbookPage {
  readonly id: string;
  readonly title: string;
  readonly markdown: string;
}
export interface RunbookBook {
  readonly v: 1;
  readonly sha256: string;
  readonly pages: readonly RunbookPage[];
}

export class RunbookBuildError extends Error {}

const sha = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");

/** The first level-one heading, else the id: the page's title in lists and on the page. */
export function titleOf(id: string, markdown: string): string {
  for (const line of markdown.split("\n")) {
    const m = /^# (.+?)\s*$/.exec(line);
    if (m?.[1] !== undefined) return m[1].slice(0, 200);
  }
  return id;
}

/** The book from a directory's Markdown files. Throws RunbookBuildError, naming the file, on the first fault. */
export function buildRunbooks(dir: string): RunbookBook {
  const names = readdirSync(dir)
    .filter((n) => n.endsWith(".md"))
    .sort();
  const pages: RunbookPage[] = [];
  let total = 0;
  for (const name of names) {
    const stem = name.slice(0, -3);
    const id = name === "README.md" ? INDEX_ID : stem;
    if (!RUNBOOK_ID.test(id)) throw new RunbookBuildError(`${name}: the id ${JSON.stringify(id)} is not a runbook id`);
    if (id === INDEX_ID && name !== "README.md") throw new RunbookBuildError(`${name}: the id "index" is README.md's`);
    const raw = readFileSync(join(dir, name), "utf8").replace(
      /^<!-- console:(PASSKEY_RECOVERY|STACK_EXECUTION) -->\r?\n[\s\S]*?^<!-- \/console:\1 -->$/gm,
      "{{$1}}",
    );
    if (raw.includes("\0")) throw new RunbookBuildError(`${name}: contains a NUL byte`);
    const markdown = raw.replace(/\r\n?/g, "\n");
    try {
      runbookMarkdown(markdown, "ecs");
    } catch (error) {
      throw new RunbookBuildError(`${name}: ${error instanceof Error ? error.message : String(error)}`);
    }
    const bytes = Buffer.byteLength(markdown, "utf8");
    if (bytes > PAGE_MAX_BYTES) throw new RunbookBuildError(`${name}: ${bytes} bytes is over ${PAGE_MAX_BYTES}`);
    total += bytes;
    pages.push({ id, title: titleOf(id, markdown), markdown });
  }
  if (!pages.some((p) => p.id === INDEX_ID)) throw new RunbookBuildError("README.md, the index, is missing");
  if (total > BOOK_MAX_BYTES) throw new RunbookBuildError(`the book is ${total} bytes, over ${BOOK_MAX_BYTES}`);
  pages.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { v: 1, sha256: sha(JSON.stringify(pages)), pages };
}

const USAGE = `usage: tsx tools/build-runbooks.ts --out <file> [--dir <runbooks dir>]

Embeds runbooks/*.md into one JSON file the console serves at /runbooks/<id>.
`;

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  let out: string | undefined;
  let dir = join(ROOT, "runbooks");
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--out") out = argv[++i];
    else if (arg === "--dir") dir = resolve(argv[++i] ?? "");
    else if (arg === "--help" || arg === "-h") {
      stdout(USAGE);
      return 0;
    } else {
      stdout(`unknown argument ${arg}\n\n${USAGE}`);
      return 64;
    }
  }
  if (out === undefined || out === "") {
    stdout(`--out names the file to write\n\n${USAGE}`);
    return 64;
  }
  try {
    const book = buildRunbooks(dir);
    mkdirSync(dirname(resolve(out)), { recursive: true });
    writeFileSync(out, `${JSON.stringify(book)}\n`, "utf8");
    stdout(`${out}  ${book.pages.length} runbooks  sha256 ${book.sha256}\n`);
    return 0;
  } catch (e) {
    if (e instanceof RunbookBuildError) {
      stdout(`runbooks: ${e.message}\n`);
      return 65;
    }
    throw e;
  }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
