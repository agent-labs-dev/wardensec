import { beforeAll, describe, expect, it } from "vitest";
import { codeWords } from "../src/authority/setup-words.js";
import { OWN_ALARMS } from "../src/run/self.js";
import { SETUP_CODE } from "../src/testing/authority-ledger.js";
import {
  ALARM,
  ATTACK,
  allClear,
  asksTooOften,
  BUSY,
  type Built,
  countOfReads,
  doubts,
  EXCEPTIONS,
  type Exception,
  everyState,
  except,
  type Found,
  falseAlarm,
  fillForm,
  firstProblem,
  honestNeeds,
  honestTitle,
  longForm,
  lostAwsLinks,
  lostFiles,
  lostWork,
  mainButton,
  NORMAL,
  NOTHING,
  namelessRows,
  type Page,
  pageName,
  pageScript,
  report,
  SCANNING,
  SETUP,
  type SignedOutPage,
  STATES,
  type State,
  sameSentence,
  seeAllHref,
  signedOutPages,
  stateAgain,
  stateElsewhere,
  stateOnHome,
  statesOf,
  TAMPER_ALARMS,
  UNSIGNED,
  UNSIGNED_SCANNED,
  unstyled,
  wayOn,
} from "./page-contract.js";

// The page contract, held on every page in seven states. First each check proves that it can tell a good page from a
// bad one; then the pages of the console are read as a person reads them. The number of a test is the rule of the
// design contract that it holds. Nothing here holds a sentence in place.

const FOOT = '<a data-rail-checks href="/install">Warden: working</a>';
const STATE = '<p data-warden-state="working">Warden is working. Last full scan at 06:00.</p>';
const ROW = '<li><a href="/f/a1">Critical press-kit: anyone on the internet can read this bucket.</a></li>';
const page = (main: string, foot = FOOT): string =>
  `<html><head><link rel="stylesheet" href="/a/1.css"></head><body><nav>${foot}</nav><main>${main}</main></body></html>`;
const home = (title: string, rows: string, more = ""): string =>
  page(`<h1>${title}</h1>${STATE}<section id="fix-first"><h2>Fix these first</h2><ol>${rows}</ol>${more}</section>`);
const HOME = home("1 critical problem", ROW);
const list = (rows: string): string => page(`<h1>Findings</h1><ul>${rows}</ul>`);
const finding = (title: string) => ({ url: "/f/a1", html: page(`<h1>${title}</h1><a href="/findings">All</a>`) });
const on = (url: string, html: string) => ({ url, html });
const needsYou = (n: number): string => page("", `<a href="/needs">Needs you <span>${n}</span></a>`);
const form = (fields: string): string => page(`<form action="/x"><input name="display" value="Ada">${fields}</form>`);
const aws = (to: string): string => page(`<a href="https://us-east-1.console.aws.amazon.com${to}">Open in AWS</a>`);
/** The script of a page: it reads the address, listens, and asks for the live state again and again. */
const poll = (ms: number): string => `
  if (location.hash.length > 1) document.getElementById(location.hash.slice(1));
  window.addEventListener("hashchange", function () {});
  setInterval(function () { fetch("/live.json"); }, ${ms});
`;
const SEE_ALL = '<a href="/findings?sev=critical">See all 14 critical problems</a>';

/** Each check with what it says about a good page, and about bad ones that have one fault each. */
const SAMPLES: readonly { readonly check: string; readonly good: string[][]; readonly bad: string[][] }[] = [
  {
    check: "1. the first problem has a name and comes first",
    good: [firstProblem(HOME)],
    bad: [
      firstProblem(page(`<p>${"word ".repeat(40)}</p><ol>${ROW}</ol>`)),
      firstProblem(page('<ol><li><a href="/f/a1">Critical Cross-account role trust</a></li></ol>')),
      firstProblem(page('<ol><li><a href="/f/a1">A role with a hidden name: anyone can use it.</a></li></ol>')),
      firstProblem(page("<p>All is well.</p>")),
    ],
  },
  {
    check: "2. Home says the state of Warden once",
    good: [stateOnHome(HOME)],
    bad: [
      stateOnHome(page(ROW)),
      stateOnHome(page(STATE + STATE)),
      stateOnHome(page('<p data-warden-state="fine">Warden is working.</p>')),
      stateOnHome(page('<p data-warden-state="working">Health OK</p>')),
      stateOnHome(page(STATE, "")),
      stateOnHome(page(STATE, `${FOOT}<p>Warden: look</p>`)),
    ],
  },
  {
    check: "2. another page does not say it",
    good: [
      stateElsewhere(page(ROW), "gaps"),
      stateElsewhere(page("<p data-warden-alert>Warden stopped reading live events.</p>"), "not-watching"),
    ],
    bad: [
      stateElsewhere(page("<p>Warden is working. Last full scan at 06:00.</p>"), "working"),
      stateElsewhere(page("<p data-warden-alert>Look at your install.</p>"), "gaps"),
      stateElsewhere(page(ROW, ""), "working"),
    ],
  },
  {
    check: "2. no page says it in a third place",
    good: [stateAgain(HOME), stateAgain(page("<p data-warden-alert>Action needed</p>"))],
    bad: ["Health Failing", "Needs attention", "Self checks · 6 open", "AI checks off"].map((s) =>
      stateAgain(page(`<p>${s}</p>`)),
    ),
  },
  {
    check: "3. a false alarm changes nothing",
    good: [
      falseAlarm("wardensec-lane-stalled", HOME, HOME),
      falseAlarm("wardensec-unexpected-write", HOME, HOME.replace('"working"', '"check-install"')),
    ],
    bad: [falseAlarm("wardensec-lane-stalled", HOME, HOME.replace('"working"', '"not-watching"'))],
  },
  {
    check: "4. a row has a name",
    good: [namelessRows(HOME), namelessRows(list("<li>V-015 press-kit: anyone can read it.</li>"))],
    bad: [
      namelessRows(list("<li>Role withheld: anyone can use it.</li>")),
      namelessRows(list("<li>press-kit, invoices +8 more</li>")),
      namelessRows(list("<li>Account-wide: no detector runs.</li>")),
      namelessRows(list("<li>High V-015</li>")),
      namelessRows(list("<li>0123456789abcdef open</li>")),
      namelessRows(list('<li><a href="/f/a1">f/a1</a></li>')),
    ],
  },
  {
    check: "4. a finding has one sentence",
    good: [
      sameSentence(finding("press-kit: anyone on the internet can read this bucket"), on("/findings", list(ROW))),
      sameSentence(finding("press-kit: anyone can read it"), on("/needs", list("<li>Nothing.</li>"))),
    ],
    bad: [sameSentence(finding("Bucket readable by anyone"), on("/findings", list(ROW)))],
  },
  {
    check: "4. a link to AWS opens the thing",
    good: [
      lostAwsLinks(aws("/s3/buckets/invoices?region=us-east-1")),
      lostAwsLinks(aws("/iam/home#/roles/details/DeployRole")),
      lostAwsLinks(aws("/ec2/home?region=us-east-1#InstanceDetails:instanceId=i-0a1b2c")),
      lostAwsLinks(aws("/secretsmanager/secret?name=token&region=us-east-1")),
    ],
    bad: [
      lostAwsLinks(aws("/console/home?region=us-east-1")),
      lostAwsLinks(aws("/guardduty/home?region=us-east-1#/findings")),
      lostAwsLinks(aws("/ec2/home?region=us-east-1#LoadBalancers:")),
      lostAwsLinks(aws("/ecs/v2/clusters?region=us-east-1")),
    ],
  },
  {
    check: "4. the number in the title counts the rows",
    good: [
      honestTitle(HOME, null),
      honestTitle(home("1 critical problem", `${ROW}<li><a href="/f/b2">GuardDuty says: odd login.</a></li>`), null),
      honestTitle(home("14 critical problems", ROW, SEE_ALL), page("<p>14 problems</p>")),
      honestTitle(home("1 critical problem", ROW, '<a href="/#not-checked">See all 3</a>'), null),
      honestTitle(home("Nothing to fix", ""), null),
    ],
    bad: [
      honestTitle(home("2 critical problems", ROW), null),
      honestTitle(home("9 critical problems", ROW, SEE_ALL), page("<p>14 problems</p>")),
      honestTitle(home("14 critical problems", ROW, SEE_ALL), page("<p>9 problems</p>")),
      honestTitle(home("14 critical problems", ROW, SEE_ALL), null),
      honestTitle(page("<h1>2 critical problems</h1>"), null),
    ],
  },
  {
    check: "4. the number at Needs you counts the rows",
    good: [
      honestNeeds(needsYou(1), list(ROW)),
      honestNeeds(needsYou(1), page(`<ul>${ROW}</ul><section><h2>Can wait</h2><ul>${ROW}</ul></section>`)),
      honestNeeds(needsYou(0), list("<li>No full scan has finished yet.</li>")),
    ],
    bad: [
      honestNeeds(needsYou(3), list(ROW)),
      honestNeeds(needsYou(1), page(`<h1>Needs you 3</h1><ul>${ROW}</ul>`)),
      honestNeeds(needsYou(1), page(`<ul>${ROW}</ul><section><h2>Today</h2><ul>${ROW}</ul></section>`)),
      honestNeeds(needsYou(1), list("<li>No full scan has finished yet.</li>")),
    ],
  },
  {
    check: "4. all clear",
    good: [allClear(page("<p>The first scan is running.</p><p>10 open</p>"))],
    bad: ["No open findings.", "No problems", "0 open · 0 critical"].map((s) => allClear(page(`<p>${s}</p>`))),
  },
  {
    check: "5. no count of reads",
    good: [countOfReads(page("<p>None of your 12 buckets was checked for public access.</p>"))],
    bad: [countOfReads(page("<details><summary>Scan</summary><p>Coverage: 415 of 416 reads</p></details>"))],
  },
  {
    check: "6. the first form is short",
    good: [
      longForm(form("")),
      longForm(form("<details><summary>More</summary><input name='regions' disabled></details>")),
    ],
    bad: [
      longForm(form("<input name='invite_email'>")),
      longForm(form("<input name='scope'>")),
      longForm(form("<details><summary>More</summary><input name='regions'></details>")),
    ],
  },
  {
    check: "6. a mistake loses nothing and gives no setup word back",
    good: [lostWork(form(""), "Ada", ["abbey", "baker"])],
    bad: [lostWork(form(""), "Grace", ["abbey"]), lostWork(form("<p>You wrote abbey.</p>"), "Ada", ["abbey"])],
  },
  {
    check: "7. a page has a way on",
    good: [wayOn(page('<h1>Done</h1><a href="/">Open Home</a>')), wayOn(page("<h1>Setup runs</h1>"), true)],
    bad: [
      wayOn(page('<h1><a href="/">Done</a></h1>')),
      wayOn(page("<h1>Done</h1>")),
      wayOn(page('<div data-warden-alert><a href="/settings">Confirm an address</a></div><h1>Done</h1>')),
    ],
  },
  {
    check: "7. one main button before the first signature, none while setup runs",
    good: [mainButton(page('<a class="button primary" href="/genesis">Sign</a>'), 1), mainButton(HOME, 0)],
    bad: [
      mainButton(HOME, 1),
      mainButton(page('<button class="primary">Sign</button>'), 0),
      mainButton(page('<button class="primary">Sign</button><button class="primary">Later</button>'), 1),
    ],
  },
  {
    check: "11. a page has its style",
    good: [unstyled(HOME), unstyled("<style>p{color:red}</style><p>Signed out</p>")],
    bad: [unstyled("<p>Signed out</p>"), unstyled("<style data-snappy>html{color:red}</style><p>Signed out</p>")],
  },
  {
    check: "11. a page asks for no file that its reader cannot load",
    good: [lostFiles('<link rel="icon" href="data:,"><style>p{color:red}</style>', []), lostFiles(HOME, ["/a/1.css"])],
    bad: [lostFiles(HOME, []), lostFiles('<script src="/a/1.js"></script>', ["/a/1.css"])],
  },
  {
    check: "12. a doubt has an act",
    good: [doubts(page('<section><p>One bucket could not be read.</p><a href="/x">See why</a></section>'))],
    bad: [doubts(page('<a href="/">Home</a><section><p>One bucket could not be read.</p></section>'))],
  },
];

describe("each check", () => {
  it.each(SAMPLES)("$check", ({ good, bad }) => {
    for (const problems of good) expect(problems).toEqual([]);
    for (const problems of bad) expect(problems).toHaveLength(1);
  });

  it("11. asks for the live state at most every two seconds, and every ten while nothing changes", async () => {
    expect(await asksTooOften(poll(10_000))).toEqual([]);
    expect(await asksTooOften(poll(1000))).toHaveLength(1);
    expect(await asksTooOften(poll(2500))).toHaveLength(1);
    expect(await asksTooOften("")).toHaveLength(1);
  });

  it("takes an exception off the problems, and names one that nothing needs", () => {
    const exception = (on: string, words: string): Exception => ({
      rule: 12,
      page: on,
      words,
      reason: "a sample",
    });
    const found = [
      { page: "/ledger", problem: '"ledger" in "the ledger"' },
      { page: "/runs", problem: '"ledger" in "the ledger"' },
    ];
    const [here, gone, all] = [
      exception("/ledger", "ledger"),
      exception("/", "ledger"),
      exception("every page", "lane"),
    ];
    expect(except(found, [here])).toEqual({ left: [found[1]], unneeded: [] });
    expect(except(found, [{ ...here, words: undefined }])).toEqual({ left: [found[1]], unneeded: [] });
    expect(except(found, [here, gone, all])).toEqual({ left: [found[1]], unneeded: [gone, all] });
  });

  it("gives each exception a reason", () => {
    for (const e of EXCEPTIONS) {
      expect(e.reason.length).toBeGreaterThan(20);
    }
  });
});

// A console is built once for each state. On a busy computer that takes a minute.
const BUILD_MS = 300_000;
const WITH_FINDINGS = [NORMAL, BUSY, ALARM, ATTACK] as const;
const WATCHING = [NOTHING, ...WITH_FINDINGS] as const;
/** The pages that speak about one thing in each row, or on the whole page. */
const ABOUT_THINGS = new Set(["/", "/needs", "/findings", "/posture", "/posture/ranking", "/f/<finding>"]);
let built: ReadonlyMap<State, Built> = new Map();
beforeAll(async () => {
  built = await everyState();
}, BUILD_MS);

const at = (state: State): Built => {
  const b = built.get(state);
  if (b === undefined) throw new Error(`no console for: ${state}`);
  return b;
};
/** Every problem is on the list of exceptions, and every exception of the rule is needed. */
const settled = (rule: Exception["rule"], found: readonly Found[]): void => {
  const { left, unneeded } = except(
    found,
    EXCEPTIONS.filter((e) => e.rule === rule),
  );
  expect(report(left)).toBe("");
  expect(unneeded).toEqual([]);
};
const html = (state: State, url: string): string => at(state).pages.find((p) => p.url === url)?.html ?? "";
/** Runs a check on every page of some states. */
const read = (states: readonly State[], check: (p: Page, state: State) => readonly string[]): Found[] =>
  states.flatMap((state) =>
    at(state).pages.flatMap((p) => check(p, state).map((problem) => ({ page: pageName(p.url), state, problem }))),
  );

describe("the contract, on every page", () => {
  it("reads every page in every state, five findings and one case", () => {
    // Without a ranking of all findings there is no page for the rest of it.
    const right = (p: Page): boolean => p.status === 200 || (p.url === "/posture/ranking" && p.status === 404);
    expect(report(read(STATES, (p) => (right(p) ? [] : [`the page answers ${p.status}`])))).toBe("");
    const kinds = WITH_FINDINGS.map((s) => at(s).pages.map((p) => pageName(p.url)));
    expect(kinds.map((k) => k.filter((n) => n === "/f/<finding>").length)).toEqual([5, 5, 5, 5]);
    expect(kinds[3]).toContain("/c/<case>");
  });

  it("1. Home names the first problem within 40 words, also while an alarm rings", () => {
    expect(report(read([NORMAL, BUSY, ALARM], (p) => (p.url === "/" ? firstProblem(p.html) : [])))).toBe("");
  });

  it("2. says the state of Warden once on Home, once in the menu foot and nowhere else", () => {
    const found = read(WATCHING, (p, state) => {
      if (p.url === "/") return stateOnHome(p.html);
      return p.url === "/install" ? [] : stateElsewhere(p.html, statesOf(html(state, "/")).join());
    });
    expect(report(found)).toBe("");
  });

  const again = () =>
    except(
      read(STATES, (p) => (p.url === "/install" ? [] : stateAgain(p.html))),
      EXCEPTIONS.filter((e) => e.rule === 2),
    );

  it("2. has no third place for a state", () => {
    expect(report(again().left)).toBe("");
  });

  it("2. needs each of its exceptions", () => {
    expect(again().unneeded).toEqual([]);
  });

  it(
    "3. a false alarm changes nothing, and an alarm that can mean a break-in is heard",
    async () => {
      // On an install that works well: a state that is red already would hide what an alarm does.
      const { open } = at(NOTHING);
      const quiet = html(NOTHING, "/");
      const found: Found[] = [];
      const heard = new Set<string>();
      for (const alarm of OWN_ALARMS) {
        open.ring(alarm);
        const ringing = (await open.get("/")).html;
        if (statesOf(ringing).join() !== statesOf(quiet).join()) heard.add(alarm);
        for (const problem of falseAlarm(alarm, quiet, ringing))
          found.push({ page: `/ while ${alarm} rings`, problem });
      }
      open.ring(null);
      expect(report(found)).toBe("");
      expect(heard).toEqual(TAMPER_ALARMS);
    },
    BUILD_MS,
  );

  it("4. every row has a name", () => {
    expect(report(read(STATES, (p) => (ABOUT_THINGS.has(pageName(p.url)) ? namelessRows(p.html) : [])))).toBe("");
  });

  it("4. a link to AWS on a row or a finding opens the thing itself", () => {
    expect(report(read(STATES, (p) => (ABOUT_THINGS.has(pageName(p.url)) ? lostAwsLinks(p.html) : [])))).toBe("");
  });

  it("4. a finding has the same sentence on Home, Needs you, Findings and its own page", () => {
    const found = read(WITH_FINDINGS, (p, state) =>
      pageName(p.url) === "/f/<finding>"
        ? ["/", "/needs", "/findings"].flatMap((url) => sameSentence(p, { url, html: html(state, url) }))
        : [],
    );
    expect(report(found)).toBe("");
  });

  it("4. the number in the title of Home is the number of rows, here and on the page it opens", async () => {
    const found: Found[] = [];
    for (const state of WATCHING) {
      const href = seeAllHref(html(state, "/"));
      const opened = href === null ? null : (await at(state).open.get(href)).html;
      for (const problem of honestTitle(html(state, "/"), opened)) found.push({ page: "/", state, problem });
    }
    expect(report(found)).toBe("");
  });

  it("4. the number at Needs you is the number of rows there", () => {
    const found = read(STATES, (p, state) => (p.url === "/" ? honestNeeds(p.html, html(state, "/needs")) : []));
    expect(report(found)).toBe("");
  });

  it("4. says that there are no problems only after a finished scan", () => {
    expect(report(read([SETUP, UNSIGNED, SCANNING], (p) => allClear(p.html)))).toBe("");
  });

  it("5. no page counts reads, but for Health and Runs", () => {
    // Watching lists what this release leaves out by design, one line for each kind with its number.
    const counts = new Set(["/install", "/runs", "/settings?tab=watching"]);
    expect(report(read(STATES, (p) => (counts.has(p.url) ? [] : countOfReads(p.html))))).toBe("");
  });

  it("6. the first form asks for no invitation and no scope, and sends nothing unseen", () => {
    settled(
      6,
      read([UNSIGNED], (p) => (p.url === "/genesis" ? longForm(p.html) : [])),
    );
  });

  it("6. a mistake in the first form keeps the name and gives no setup word back", async () => {
    const words = codeWords(SETUP_CODE);
    const typed = { display: "Ada Example", words: words.slice(1).join(" ") };
    const filled = fillForm(html(UNSIGNED, "/genesis"), "display", typed);
    if (filled === null) throw new Error("the first form has no field for a name");
    const answer = await at(UNSIGNED).open.post(filled.action, filled.fields);
    expect(answer.status).toBe(422);
    expect(lostWork(answer.html, typed.display, words)).toEqual([]);
  });

  it("7. every page has a way on besides its title, and one main button before the first signature", () => {
    const unsigned = [SETUP, UNSIGNED, UNSIGNED_SCANNED] as const;
    settled(7, [
      ...read(STATES, (p, state) => wayOn(p.html, state === SETUP)),
      ...read(unsigned, (p, state) => mainButton(p.html, state === SETUP ? 0 : 1)),
    ]);
  });

  const signedOut = async (check: (p: SignedOutPage) => readonly string[]): Promise<Found[]> => {
    const pages = await signedOutPages();
    expect(pages.length).toBeGreaterThan(10);
    return pages.flatMap((p) => check(p).map((problem) => ({ page: p.url, problem })));
  };

  it("11. every page has its style, and one before the sign-in asks for no file behind it", async () => {
    settled(11, [
      ...read(STATES, (p) => unstyled(p.html)),
      ...(await signedOut((p) => [...unstyled(p.html), ...lostFiles(p.html, p.files)])),
    ]);
  });

  it("11. an open page asks for the live state no more often than that", async () => {
    expect(await asksTooOften(pageScript(html(NORMAL, "/")))).toEqual([]);
  });
});
