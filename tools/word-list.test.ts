import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { DISPLAY_READ_WORDS } from "../src/console/words/read-failures.js";
import { type CfnValue, parseTemplate } from "./cfn.js";
import { localConsole } from "./console-local.js";
import {
  type Built,
  doubts,
  EXCEPTIONS,
  everyState,
  except,
  type Found,
  inside,
  linesOf,
  mainOf,
  NORMAL,
  type Page,
  pageName,
  parsePage,
  place,
  report,
  type State,
  signedOutPages,
  UNSIGNED,
} from "./page-contract.js";
import { literalsOf, refused, WORDS } from "./word-list.js";

// One name for one thing, wherever a person reads: every page in every state, the answers to an error, the mails, the
// texts in the templates that become a mail, and the terminal.

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const TEMPLATES = join(ROOT, "infra/cloudformation");
const TERMINAL = [
  "src/setup/go-output.ts",
  "src/setup/stop-screen.ts",
  "src/setup/card.ts",
  "src/setup/plan-summary.ts",
  "src/cli/stop-format.ts",
];
/** The mail words, and the invitation to a new person. */
const MAILS = ["src/notify/words.ts", "src/gate/cognito-settings.ts"];

const inText = (page: string, text: string, where = ""): Found[] =>
  refused(text).map(({ word, text: said, at }) => {
    // The word with a few words on each side, so that a person finds the place.
    const before = /(?:\S+\s+){0,5}\S*$/.exec(text.slice(0, at))?.[0] ?? "";
    const after = /^\S*(?:\s+\S+){0,5}/.exec(text.slice(at + said.length))?.[0] ?? "";
    const near = `${before}${said}${after}`.replace(/\s+/g, " ").trim();
    return { page, problem: `"${said}" in "${near}"${where}, say ${word.say}` };
  });

/** The six check words of a record come by chance from a list of 1024 words, and "ledger" is one of them. */
const CHECK_WORDS = new RegExp(
  `\\b(?:(?:${readFileSync(join(ROOT, "src/authority/kernel/data/seal-words.txt"), "utf8").trim().split(/\s+/).join("|")})\\b\\s*){6}`,
  "g",
);

/** What a person can read on a page, without its code. The frame around main is the same on every page. */
const inPage = (p: Page): Found[] => {
  const page = parsePage(p.html);
  const main = mainOf(page);
  return linesOf(page, "words").flatMap((l) => {
    const own = inside(l.el, (e) => e === main);
    return inText(own ? pageName(p.url) : "every page", l.text.replace(CHECK_WORDS, ""), place(l));
  });
};

const inSource = (file: string): Found[] =>
  literalsOf(join(ROOT, file)).flatMap((l) => inText(`${file}:${l.line}`, l.text));

const stringsIn = (v: CfnValue | undefined): string[] => {
  if (typeof v === "string") return [v];
  return v !== null && typeof v === "object" ? Object.values(v).flatMap(stringsIn) : [];
};
const MAIL_KEYS = new Set(["AlarmDescription", "InputTemplate", "EmailSubject", "EmailMessage"]);
/** The texts of a resource that a mail prints. */
const mailed = (v: CfnValue): string[] =>
  v === null || typeof v !== "object"
    ? []
    : Object.entries(v).flatMap(([key, x]) => (MAIL_KEYS.has(key) ? stringsIn(x) : mailed(x)));
const mailTexts = readdirSync(TEMPLATES)
  .filter((f) => f.endsWith(".yaml"))
  .flatMap((file) =>
    Object.entries(parseTemplate(readFileSync(join(TEMPLATES, file), "utf8")).Resources ?? {}).flatMap(([id, r]) =>
      mailed(r).map((text) => ({ page: `${file} ${id}`, text })),
    ),
  );

/** The same words on the same page count once, in whatever states they stand. */
const once = (found: readonly Found[]): Found[] => [
  ...new Map(found.map((f) => [`${f.page} ${f.problem}`, f])).values(),
];

/** What is wrong on a page: an old word, or a doubt with nothing to do about it. */
const problemsOn = (p: Page): Found[] => [
  ...inPage(p),
  ...doubts(p.html).map((problem) => ({ page: pageName(p.url), problem })),
];
const ALLOWED = EXCEPTIONS.filter((e) => e.rule === 12);

let onPages: ReturnType<typeof except> = { left: [], unneeded: [] };
let built: ReadonlyMap<State, Built> = new Map();
const isDoubt = (f: Found): boolean => f.problem.includes("nothing to do about it");
beforeAll(async () => {
  built = await everyState();
  const pages = [...built.values()].flatMap((b) => b.pages);
  onPages = except(once(pages.flatMap(problemsOn)), ALLOWED);
}, 300_000);

describe("the word list", () => {
  const SAMPLES: Readonly<Record<string, string>> = {
    "alarm name": "wardensec-lane-stalled",
    "part N of M": "part 1 of 2",
    "sign part N": "sign part 1",
  };

  it.each(WORDS)("finds $never as a whole word, in any case", ({ never }) => {
    const said = SAMPLES[never] ?? never;
    for (const text of [`Ask the ${said} first.`, said.toUpperCase(), `The ${said}.`]) {
      expect(refused(text).map((h) => h.word.never)).toContain(never);
    }
  });

  it("passes code, addresses and the names of machines", () => {
    const html = `<main><p>Open <a href="/ledger">the signed records</a> or run <code>warden ledger show</code>.</p>
      <p>Role wardensec-gate-reader, file ledger.json, https://warden.example.com/ledger/12, signer:GetProfile</p>
      <p>A second approver signs with a passkey. AWS Signer signs the code. Twofold, aggregate, ticket.</p>
      <p>Install check words ledger polecat ragweed goatherd heifer candela</p></main>`;
    expect(inPage({ url: "/", status: 200, html })).toEqual([]);
  });

  it("names the page, the word as it stands there, the fold and the better word", () => {
    const html = "<main><details><summary>Details for support</summary><p>The Lane is late.</p></details></main>";
    const found = [{ page: "/runs", problem: expect.stringContaining('"Lane" in "The Lane is late." in the fold') }];
    expect(inPage({ url: "/runs", status: 200, html })).toEqual(found);
    expect(inPage({ url: "/runs", status: 200, html: "<nav>Lanes</nav><main></main>" })[0]?.page).toBe("every page");
    expect(inPage({ url: "/bare", status: 200, html: "<p>Lanes</p>" })[0]?.page).toBe("/bare");
  });
});

describe("one name for one thing", () => {
  it("finds words to read in each file", () => {
    for (const file of [...MAILS, ...TERMINAL]) expect(literalsOf(join(ROOT, file)), file).not.toEqual([]);
    expect(mailTexts.length).toBeGreaterThan(80);
  });

  it("on every page in every state", () => {
    expect(report(onPages.left.filter((f) => !isDoubt(f)))).toBe("");
  });

  it("and no doubt without an act", () => {
    expect(report(onPages.left.filter(isDoubt))).toBe("");
  });

  it("needs each of its exceptions", () => {
    expect(onPages.unneeded).toEqual([]);
  });

  // A page prints the name of a read that failed. On a busy computer a read can run out of time in any test above, so
  // each name is checked here on purpose and not by chance.
  it("in the name of each read, for the day it fails", () => {
    const names = Object.values(DISPLAY_READ_WORDS).flatMap((text) => inText("a read that failed", text));
    expect(report(once(names))).toBe("");
  });

  it("on the page of the signed records, whichever read of the store fails", async () => {
    const { harness, serve } = await localConsole({ WARDEN_LOCAL_SCENARIO: "quiet" });
    const store = harness.deps.store.state as unknown as Record<string, () => Promise<never>>;
    const reads = Object.getOwnPropertyNames(Object.getPrototypeOf(store)).filter((n) => /^(?:get|list|read)/.test(n));
    const pages: Page[] = [];
    for (const read of reads) {
      const failing = vi.spyOn(store, read).mockRejectedValue(new DOMException("no reply", "TimeoutError"));
      const sent = { method: "GET", url: "/ledger", headers: { cookie: "wardensec_local_as=alice" }, body: "" };
      const res = await serve(sent);
      pages.push({ url: "/ledger", status: res.status, html: String(res.body) });
      failing.mockRestore();
    }
    expect(pages.filter((p) => p.html.includes("read failed")).length).toBeGreaterThan(0);
    expect(report(except(once(pages.flatMap(problemsOn)), ALLOWED).left)).toBe("");
  });

  it("in the answers to an error", async () => {
    const signedIn = built.get(NORMAL)?.open;
    const unsigned = built.get(UNSIGNED)?.open;
    if (signedIn === undefined || unsigned === undefined) throw new Error("no console");
    const pages = [
      ...(await signedOutPages()),
      ...(await Promise.all(["/nothing-here", "/f/none", "/c/none", "/rules/V-999"].map((url) => signedIn.get(url)))),
      await signedIn.post("/", {}),
      await signedIn.post("/genesis/draft", {}),
      await unsigned.post("/genesis/draft", { first_signature: "1" }),
    ];
    for (const p of pages) expect(linesOf(parsePage(p.html)), p.url).not.toEqual([]);
    expect(report(once(pages.flatMap(inPage).filter((f) => f.page !== "every page")))).toBe("");
  });

  // These two sets of texts belong to other parts of Warden and change with them. Each number can only get smaller.
  it("in the mails and the invitation", () => {
    const left = once(MAILS.flatMap(inSource));
    expect(left.length, `lower this number when it falls\n${report(left)}`).toBe(6);
  });

  // An alarm text is part of a signed template, and a changed template asks every install for an upgrade of its
  // stacks. So these texts change together with the next change of their template. The number can only get smaller.
  it("in the texts of the templates that become a mail, but for those that wait for their template", () => {
    const left = once(mailTexts.flatMap((t) => inText(t.page, t.text)));
    expect(left.length, `lower this number when it falls\n${report(left)}`).toBe(68);
  });

  it("in the terminal", () => {
    const left = once(TERMINAL.flatMap(inSource));
    expect(left.length, `lower this number when it falls\n${report(left)}`).toBe(2);
  });
});
