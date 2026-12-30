import { describe, expect, it } from "vitest";
import { VULN_FIX_TEMPLATE_IDS } from "../../agent/harden/fix-templates/vulns.js";
import { type FixUnit, headline as unitHeadline } from "../../vulns/units.js";
import { fix, tighten, withHarden } from "../__fixtures__/harden.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { HOSTILE, model, NOW, tail, unit } from "../__fixtures__/vulns.js";
import { SignOutcomes } from "../authority/decide.js";
import { glossaryHtml } from "../html.js";
import type { VulnPageModel } from "../model/vulns.js";
import {
  attackViolations,
  claimViolations,
  dumpViolations,
  plainViolations,
  remnantViolations,
  screenText,
} from "../words/plain.js";
import { headlineAround } from "../words/vulns.js";
import { K1, Ledger, newKey, run } from "./__fixtures__/authority.js";
import { hardenBody } from "./harden.js";
import {
  applyFilters,
  countsOf,
  FIX_NOW_CARDS,
  groupings,
  LONG_TAIL_PAGE,
  readFilters,
  type VulnPageOptions,
  vulnsBody,
} from "./vulns.js";

// the Vulnerabilities page in each state, its downloads, and the hostile strings that reach it.

const opts: VulnPageOptions = { now_ms: NOW, filters: {}, unit: null, keeper: true };
const body = (m: VulnPageModel | null, o: Partial<VulnPageOptions> = {}) =>
  vulnsBody(m === null ? { kind: "first_run" } : { kind: "model", model: m }, { ...opts, ...o });

function gates(fragment: string, where: string): void {
  // The screen as a reader has it: the body inside the shell, whose foot carries the glossary that defines keeper.
  const html = `${fragment}${glossaryHtml()}`;
  const text = screenText(html);
  expect(plainViolations(text, { keepers: 1 }), where).toEqual([]);
  expect(remnantViolations(text), where).toEqual([]);
  expect(claimViolations(text), where).toEqual([]);
  expect(attackViolations(`<main>${html}</main>`), where).toEqual([]);
  expect(dumpViolations(`<main>${html}</main>`), where).toEqual([]);
}

describe("the page in each state", () => {
  it("first run: no data yet is said, not drawn as a clean estate", () => {
    const html = body(null);
    expect(html).toContain("No run has read your software yet");
    expect(html).not.toContain("fix now");
    gates(html, "first run");
  });

  it("unread: a reader that failed says so", () => {
    const html = vulnsBody({ kind: "unread" }, opts);
    expect(html).toContain("could not be read just now");
    gates(html, "unread");
  });

  it("everything enabled: the strip, the cards, the tables and every anchored section", () => {
    const html = body(model({ enable: [] }));
    expect(screenText(html)).toContain("Advisory knowledge as of 10:52 UTC (8 minutes ago)");
    expect(screenText(html)).toContain("1 fix now");
    expect(screenText(html)).toContain("1 this week");
    expect(screenText(html)).toContain("1 to plan");
    expect(screenText(html)).toContain("2 lower-priority");
    expect(screenText(html)).toContain("Software list read for 182 of 240 running images, functions and machines");
    for (const id of [
      "fix-now",
      "this-week",
      "plan",
      "long-tail",
      "accepted",
      "by-resource",
      "by-advisory",
      "runs",
      "enable",
      "new-today",
      "fixes",
    ]) {
      expect(html, id).toContain(`id="${id}"`);
    }
    for (const href of ["#fix-now", "#this-week", "#plan", "#long-tail", "#runs"])
      expect(html).toContain(`href="${href}"`);
    expect(html).toContain("There is nothing more to turn on.");
    gates(html, "everything enabled");
  });

  it("a card has a code headline, at most three why facts, the fix and its age, what it closes, signs of use and the actions", () => {
    const html = body(model());
    const text = screenText(html);
    expect(text).toMatch(
      /Move \S*deploy-1\S* \(2 running\) to 8\.3\.14 or later: fixes 3 vulnerabilities, 1 exploited/,
    );
    expect(text).toContain("deploy-1");
    expect(text).toContain("Exploited in the wild: in CISA's known-exploited list since 21 Oct 2026.");
    expect(text).toMatch(/Reachable from the internet through \S*alb-front\S*\./);
    expect(text).toContain("Its role can become an administrator in 2 steps.");
    // The fourth fact is cut: three, never more.
    expect(text).not.toContain("Could not tell exposure: the graph has not read this cluster.");
    expect(text).toContain("Update to 8.3.14 or later; released 6 hours ago.");
    expect(text).toContain("A fix this young may not have been tried widely.");
    expect(text).toContain("3 advisories on 2 resources");
    expect(text).toContain("No signs of use were found in the last 30 days of API calls.");
    expect(html).toMatch(/<a class="button" href="[^"]+">Open<\/a>/);
    for (const format of ["csv", "json"]) {
      expect(html).toContain(`<a class="button" href="/vulnerabilities/long-tail.${format}`);
    }
    // No proposal on Harden cites this unit's findings, so the card says so and links nowhere.
    expect(text).not.toContain("proposal written");
    expect(html).not.toContain('href="/harden');
  });

  it("draws every fixed remediation template with an apply step and rollback before any AI result", async () => {
    const h = await consoleHarness();
    h.deps.vulns = async () => model();
    const page = await h.get(ALICE, "/vulnerabilities");
    expect(page.status).toBe(200);
    const rows = [
      ...page.body.matchAll(
        /data-repair="([^"]+)"><h3>[^<]+<\/h3><dl><dt>Apply<\/dt><dd>[^<]+<\/dd><dt>Roll back<\/dt><dd>[^<]+<\/dd>/g,
      ),
    ];
    expect(rows.map((row) => row[1])).toEqual([...VULN_FIX_TEMPLATE_IDS]);
    const patch = rows.find((row) => row[1] === "vuln_patch_ssm")?.[0];
    expect(patch).toContain("AWS-RunPatchBaseline");
    expect(patch).toContain("RebootOption=NoReboot");
  });

  it("adds a manual patch template to the opened host unit without a Harden proposal", () => {
    const host = unit(1, { kind: "ami_package" });
    const html = body(model({ units: [host] }), { unit: host.id });
    const opened = html.slice(
      html.indexOf(`id="u-${host.id}"`),
      html.indexOf("</article>", html.indexOf(`id="u-${host.id}"`)),
    );
    expect(opened).toContain('data-repair="vuln_patch_ssm"');
    expect(opened).toContain("NoReboot");
    expect(opened).toContain("Roll back");
    expect(opened).not.toContain('href="/harden');
  });

  it("links a card to the Harden row that proposes its fix, and every such link lands on a row Harden draws", async () => {
    const m = model();
    const cited = m.units.flatMap((u) => u.matches.flatMap((x) => (x.finding === null ? [] : [x.finding])));
    expect(cited.length).toBeGreaterThan(0);
    const snap = await withHarden([tighten(), fix([cited[0] as string])]);
    const html = body(m, { harden: snap.harden ?? [] });
    const harden = hardenBody(snap, null);
    const targets = [...html.matchAll(/href="\/harden#([^"]+)"/g)].map((x) => x[1] as string);
    expect(targets.length).toBeGreaterThan(0);
    for (const id of targets) expect(harden, id).toContain(`id="${id}"`);
    expect(html).toMatch(/<a class="button" href="[^"]+">Review the fix proposal<\/a>/);
  });

  it("reads the proposals from the live snapshot, and links none while the agents run rules-only", async () => {
    const m = model();
    const cited = m.units.flatMap((u) => u.matches.flatMap((x) => (x.finding === null ? [] : [x.finding])));
    const snap = await withHarden([fix([cited[0] as string])]);
    const h = await consoleHarness();
    h.deps.vulns = () => Promise.resolve(m);
    h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
    expect((await h.get(ALICE, "/vulnerabilities")).body).toMatch(/href="\/harden#h-[0-9a-f]{16}"/);
    snap.agent.state = "rules_only";
    const quiet = (await h.get(ALICE, "/vulnerabilities")).body;
    expect(quiet).not.toContain('href="/harden#');
    expect(quiet).not.toContain("/harden#");
  });

  it("says a function is reachable, and that the packages of the version its API runs were not confirmed", () => {
    const html = body(model({ units: [unit(1, { why: [{ kind: "internet", via: "", version_unread: true }] })] }));
    expect(screenText(html)).toContain(
      "Reachable from the internet. Its API may run a published version of the function, directly or through an alias. Warden did not confirm which packages that version holds, so the function counts as reachable.",
    );
  });

  it("says 'could not tell exposure' when that is the reason", () => {
    const html = body(model({ units: [unit(1, { why: [{ kind: "exposure_unknown", reason: "graph_incomplete" }] })] }));
    expect(screenText(html)).toContain("Could not tell exposure: the graph has not read this cluster.");
  });

  it("opens a card to its matches, and offers Accept only to an approver and only for a finding", () => {
    const u = unit(1);
    const keeper = body(model(), { unit: u.id });
    expect(keeper).toContain('<a class="button" href="/f/1UJPRYfnu2#decide"');
    expect(keeper).toContain("Accept with a reason");
    expect(screenText(keeper)).toContain("below the finding line");
    const viewer = body(model(), { unit: u.id, keeper: false });
    expect(viewer).not.toContain("/f/1UJPRYfnu2");
    expect(viewer).not.toContain("Accept with a reason");
  });

  it.each(["fix_now", "this_week", "plan"] as const)("opens linked changes past the first rows of %s", (band) => {
    const limit = band === "fix_now" ? FIX_NOW_CARDS : 100;
    const units = Array.from({ length: limit + 1 }, (_, i) => unit(i, { band }));
    const last = units[limit] as (typeof units)[number];
    const html = body(model({ units, long_tail: [] }), { unit: last.id });
    expect(html).toContain('<details class="fold" open>');
    expect(html.slice(html.indexOf(`id="u-${last.id}"`))).toContain('class="vmatches"');
    expect(html).not.toContain('name="band"');
    expect(html).not.toContain("band=fix_now#long-tail");
  });

  it("offers all matches, groupings and accepted exceptions under their own headings", () => {
    const matches = Array.from({ length: 51 }, (_, i) => ({
      advisory: `CVE-2026-${1000 + i}`,
      handle: `res-${i}`,
      name: `host-${i}`,
      confidence: "confirmed" as const,
    }));
    const u = unit(1, {
      matches,
      why: [
        { kind: "kev", since: "" },
        { kind: "internet", via: "" },
      ],
    });
    const html = body(
      model({
        units: [u],
        long_tail: [tail(100, { account: "" })],
        accepted: Array.from({ length: 101 }, (_, i) => ({
          source: "scanner",
          seq: null,
          reason: "scanner",
          handle: `res-${i}`,
          advisory: null,
          signer: null,
          ends_ms: null,
        })),
      }),
      { unit: u.id },
    );
    expect(html).toContain('name="account" disabled');
    expect(html).toContain("Account not recorded");
    expect(html).toContain("Finding link unavailable");
    expect(html).not.toMatch(/since an unknown|internet through|Accepting asks/);
    expect(html).toContain("Reachable from the internet.");
    expect(html).toContain("50 of 51 shown");
    expect(html).toContain("100 of 101 shown");
    expect(html.slice(html.indexOf('id="by-resource"'))).toContain("host-50");
    expect(html).toContain("/vulnerabilities/r/res-50");
    expect(html).toContain("CVE-2026-1050");
  });

  it("says where each advisory new today is listed, linked to its card, and says so when it is in no list", () => {
    const u = unit(1, {
      matches: [{ advisory: "CVE-2026-9999", handle: "res-01", confidence: "confirmed", finding: null }],
    });
    const html = body(model({ units: [u] }));
    const today = html.slice(
      html.indexOf('id="new-today"'),
      html.indexOf("</section>", html.indexOf('id="new-today"')),
    );
    expect(today).toContain(`<a href="/vulnerabilities?unit=${u.id}#u-${u.id}">Fix now</a>`);
    const lower = body(model({ units: [], long_tail: [{ ...tail(1), advisory: "CVE-2026-9999" }] }));
    const listed = lower.slice(
      lower.indexOf('id="new-today"'),
      lower.indexOf("</section>", lower.indexOf('id="new-today"')),
    );
    expect(listed).toContain('<a href="#long-tail">Lower priority</a>');
    const none = body(model({ units: [], long_tail: [] }));
    const alone = none.slice(
      none.indexOf('id="new-today"'),
      none.indexOf("</section>", none.indexOf('id="new-today"')),
    );
    expect(screenText(alone)).toContain("Not in a list yet");
  });

  it("draws New today and Accepted only when a producer returned rows, and never a held-back section", () => {
    const html = body(model({ new_today: [], accepted: [] }));
    expect(html).not.toContain('id="new-today"');
    expect(html).not.toContain('id="accepted"');
    expect(html).not.toContain('id="held"');
    expect(html).not.toMatch(/<button[^>]*disabled/);
    gates(html, "no new, none accepted");
  });

  it("does not infer a disabled source from an empty inventory with no enable options", () => {
    const text = screenText(
      body(
        model({ read: { n: 0, m: 12 }, units: [], long_tail: [], new_today: [], accepted: [], runs: [], enable: [] }),
      ),
    );
    expect(text).toContain(
      "Warden has not read any software list yet. Coverage is unconfirmed. Check software coverage on the latest full scan.",
    );
    expect(text).not.toMatch(/no software source is enabled|one of the options below/);
  });

  it("nothing enabled: no software read, no units, and the way to enable more is the first thing said", () => {
    const html = body(
      model({
        read: { n: 0, m: 12 },
        units: [],
        long_tail: [],
        new_today: [],
        accepted: [],
        runs: [],
        enable: [
          { option: "inspector_ec2", account: "acct-A", region: "eu-west-1", covers: 12, running: 12 },
          { option: "inspector_ecr", account: "acct-A", region: "eu-west-1", covers: 214, running: 31 },
          { option: "ssm_dhmc", account: "acct-A", region: "eu-west-1", covers: 12, running: 12 },
          { option: "fetch_mode", account: "", region: "", covers: 0, running: null },
        ],
      }),
    );
    const text = screenText(html);
    expect(text).toContain("has not read any software list yet");
    expect(text).toContain("Nothing needs fixing right now.");
    expect(text).toContain("No software has been read yet.");
    expect(text).toContain("Turn on Inspector for ECR in eu-west-1");
    expect(text).toContain("Warden turns none of these on.");
    gates(html, "nothing enabled");
  });

  it("stale knowledge: a warning that new flaws may be missing, and never a clean look", () => {
    const html = body(model({ knowledge: { as_of_ms: NOW - 5 * 86_400_000, stale: true } }));
    // Said as Now says it: since when the list is out of date.
    expect(screenText(html)).toContain("The advisory list Warden matched against is out of date since 18 Oct 2026");
    expect(screenText(html)).not.toContain("older than it should be");
    expect(screenText(html)).toContain("5 days ago");
    expect(screenText(body(model({ knowledge: { as_of_ms: null, stale: true } })))).toContain("not fetched yet");
    gates(html, "stale");
  });

  it("Accepted lists exceptions with reason, signer and countdown, and scanner suppressions; nothing is hidden", () => {
    const text = screenText(body(model()));
    expect(text).toContain("compensating control");
    expect(text).toContain("3 days left");
    expect(text).toContain("suppressed in the scanner");
    expect(text).toContain("no end date");
  });

  it("What runs names kinds without a package manager's word, and who can answer", () => {
    const text = screenText(body(model()));
    expect(text).toContain("operating system packages");
    expect(text).toContain("JavaScript packages");
    expect(text).toContain("100 of 120 read");
    // The last column says what a clean result from each source means, under a heading that says so.
    expect(body(model())).toContain("<th>A clean result means</th>");
    expect(body(model())).not.toContain("<th>It</th>");
    expect(text).toContain("the flaw does not apply");
    expect(text).toContain("only that this source reports none");
  });
});

describe("untrusted strings", () => {
  it("are fenced and escaped wherever they appear: a hostile resource, package and account name", () => {
    const m = model({
      units: [
        unit(1, {
          subject: HOSTILE,
          why: [{ kind: "internet", via: HOSTILE }],
          matches: [{ advisory: "CVE-1", handle: HOSTILE, confidence: "likely", finding: null }],
        }),
      ],
      long_tail: [tail(1, { name: HOSTILE })],
      accepted: [
        {
          source: "exception",
          seq: 1,
          reason: "not_affected",
          handle: HOSTILE,
          advisory: null,
          signer: HOSTILE,
          ends_ms: NOW + 86_400_000,
        },
      ],
    });
    const html = body(m, { unit: m.units[0]?.id ?? null });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("onerror=alert(1)>");
    expect(html).toContain("&lt;img");
    expect(html).not.toMatch(/‮/);
    expect(html).toContain('class="untrusted"');
  });
});

describe("filters and groupings", () => {
  const rows = [
    tail(1),
    tail(2, { exploited: "wild", internet: true }),
    tail(3, { band: "plan", kind: "image", fix_available: false, account: "acct-B" }),
  ];

  it("reads only closed values, and ignores anything else", () => {
    expect(
      readFilters(new URLSearchParams("band=plan&kind=image&exploited=wild&internet=yes&fix=no&confidence=likely")),
    ).toEqual({
      band: "plan",
      kind: "image",
      exploited: "wild",
      internet: true,
      fix: false,
      confidence: "likely",
    });
    expect(readFilters(new URLSearchParams(`band=urgent&kind=<x>&internet=maybe&source=${"x".repeat(65)}`))).toEqual(
      {},
    );
    expect(readFilters(new URLSearchParams("account=acct-B"))).toEqual({ account: "acct-B" });
  });

  it("narrows the long tail by each filter and by all of them", () => {
    expect(applyFilters(rows, { exploited: "wild" })).toHaveLength(1);
    expect(applyFilters(rows, { internet: false })).toHaveLength(2);
    expect(applyFilters(rows, { band: "plan", fix: false })).toHaveLength(1);
    expect(applyFilters(rows, { account: "acct-C" })).toHaveLength(0);
    expect(applyFilters(rows, {})).toHaveLength(3);
  });

  // A row whose region was not recorded (an instance an agent reported by its id alone) says so: an instance always
  // has a region, and "global" would tell the reader something false. The filter offers no blank choice for it.
  it("says a row's region was not recorded, never global, and offers no blank region to filter by", () => {
    const first = rows[0];
    if (first === undefined) throw new Error("fixture rows");
    const html = body(model({ long_tail: [...rows, { ...first, region: "" }] }));
    const region = /<select name="region">[\s\S]*?<\/select>/.exec(html)?.[0] ?? "";
    expect(region.match(/<option value=""/g)).toHaveLength(1);
    expect(html).toContain('<td data-label="Region">Not recorded</td>');
    expect(html).not.toContain(">global<");
  });

  it("says how many match, and that they stand on more than one page", () => {
    const first = rows[0];
    if (first === undefined) throw new Error("fixture rows");
    const many = Array.from({ length: 301 }, (_, i) => ({ ...first, handle: `${first.handle}-${i}` }));
    const text = screenText(body(model({ long_tail: many })));
    expect(text).toMatch(/301 matches on \d+ resources?/);
    expect(text).toMatch(/Page 1 of \d+/);
    expect(text).not.toContain("301 of 301");
  });

  it("shows how many of the long tail the filters leave, and says so when none", () => {
    const html = body(model({ long_tail: rows }), { filters: { exploited: "wild" } });
    expect(screenText(html)).toContain("1 of 3 matches on 1 resource");
    expect(screenText(body(model({ long_tail: rows }), { filters: { account: "acct-C" } }))).toContain(
      "matches these filters",
    );
  });

  it("groups the same matches by resource and by advisory, each pair once", () => {
    const g = groupings(
      model({ units: [unit(1)], long_tail: [tail(1, { handle: "res-1", advisory: "CVE-2026-12345" })] }),
    );
    expect(g.resources.find((r) => r.key === "res-1")?.count).toBe(1);
    expect(g.advisories.find((a) => a.key === "CVE-2026-12345")?.count).toBe(1);
  });

  it("counts the bands from the units and the long tail", () => {
    expect(countsOf(model())).toEqual({ fix_now: 1, this_week: 1, plan: 1, long_tail: 2 });
  });
});

describe("the headline is the unit headline", () => {
  it("is the same words src/vulns/units.ts builds, so the page cannot drift from it", () => {
    const fu = { kind: "package", running: 3, fixes: 2, exploited: 1, to_version: "1.2.3" } as unknown as FixUnit;
    const [before, after] = headlineAround({
      kind: "package",
      running: 3,
      fixes: 2,
      exploited: 1,
      to_version: "1.2.3",
    });
    expect(`${before}SUBJECT${after}`).toBe(unitHeadline(fu, "SUBJECT"));
    const bare = { kind: "engine", running: 1, fixes: 1, exploited: 0 } as unknown as FixUnit;
    const [b2, a2] = headlineAround({ kind: "engine", running: 1, fixes: 1, exploited: 0 });
    expect(`${b2}SUBJECT${a2}`).toBe(unitHeadline(bare, "SUBJECT"));
  });
});

describe("the routes", () => {
  async function harness(m: VulnPageModel | null | "throws") {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    if (m === "throws") h.deps.vulns = () => Promise.reject(new Error("down"));
    else if (m !== null) h.deps.vulns = () => Promise.resolve(m);
    return h;
  }

  it("answers 200 for an approver and a viewer in every state, with the rail row current", async () => {
    for (const m of [null, model(), "throws"] as const) {
      const h = await harness(m);
      for (const who of [ALICE, VIEWER]) {
        const res = await h.get(who, "/vulnerabilities");
        expect(res.status).toBe(200);
        expect(res.body).toContain("<title>Vulnerabilities · Warden AI</title>");
        expect(res.body).toContain('<a href="/vulnerabilities" aria-current="page">Vulnerabilities');
        expect(dumpViolations(res.body)).toEqual([]);
      }
    }
    const h = await harness("throws");
    expect(screenText((await h.get(ALICE, "/vulnerabilities")).body)).toContain("could not be read just now");
  });

  it("follows Next to the resources after the first page, with the filters kept, and Previous back", async () => {
    const rows = Array.from({ length: LONG_TAIL_PAGE + 1 }, (_, n) => tail(100 + n));
    const h = await harness(model({ units: [], long_tail: rows }));
    const listed = (html: string) => {
      const list = html.slice(html.indexOf('id="long-tail"'), html.indexOf("data-pagination"));
      return [...list.matchAll(/host-(\d+)/g)].map((m) => m[1]);
    };
    const go = (html: string, rel: string) =>
      (new RegExp(`rel="${rel}" href="([^"#]+)`).exec(html)?.[1] ?? "").replaceAll("&amp;", "&");
    const first = (await h.get(VIEWER, "/vulnerabilities?confidence=likely")).body;
    const next = go(first, "next");
    expect(next).toContain("page=2");
    expect(next).toContain("confidence=likely");
    const second = (await h.get(VIEWER, next)).body;
    expect(second).not.toContain("data-query-ignored");
    expect(new Set(listed(first)).size).toBe(LONG_TAIL_PAGE);
    expect(new Set(listed(second)).size).toBe(1);
    expect(listed(first)).not.toContain(listed(second)[0]);
    expect(go(second, "next")).toBe("");
    expect(listed((await h.get(VIEWER, go(second, "prev"))).body)).toEqual(listed(first));
    for (const bad of ["0", "x", "1234567"])
      expect((await h.get(VIEWER, `/vulnerabilities?page=${bad}`)).body, bad).toContain("data-query-ignored");
  });

  it("phone layout: every table cell carries its heading, the page has the viewport tag and no fixed widths", async () => {
    const h = await harness(model());
    const res = await h.get(ALICE, "/vulnerabilities");
    expect(res.body).toContain('name="viewport" content="width=device-width,initial-scale=1"');
    const cells = res.body.match(/<td(?![^>]*data-label)[^>]*>/g) ?? [];
    expect(cells.filter((c) => !c.includes("colspan"))).toEqual([]);
    expect(res.body).not.toMatch(/style="[^"]*width:\s*\d+px/);
  });

  it("is one tab from Risks, and Home never says zero to fix for a read it did not make", async () => {
    const withData = await harness(model());
    const risks = (await withData.get(ALICE, "/posture")).body;
    expect(risks).toMatch(/<nav class="section-tabs"[^>]*>[\s\S]*?href="\/vulnerabilities"/);
    const without = await harness(null);
    const text = screenText((await without.get(ALICE, "/")).body);
    expect(text).not.toMatch(/Vulnerabilities: 0 to fix now/);
  });

  it("downloads the long tail as CSV and JSON by handle, and the names as written only on raw=1", async () => {
    const m = model({ long_tail: [tail(1, { name: "=cmd|' /C calc'!A0" }), tail(2, { name: "host-2" })] });
    const h = await harness(m);
    const csv = await h.get(VIEWER, "/vulnerabilities/long-tail.csv");
    expect(csv.status).toBe(200);
    expect(csv.headers["content-type"]).toBe("text/csv; charset=utf-8");
    expect(csv.headers["content-disposition"]).toBe('attachment; filename="vulnerabilities-long-tail.csv"');
    expect(csv.body.split("\r\n")[0]).toBe(
      "band,advisory,source,account,region,kind,resource,exploited,internet,confidence,fix_available",
    );
    expect(csv.body).toContain(",res-1,");
    expect(csv.body).not.toContain("calc");
    const raw = await h.get(VIEWER, "/vulnerabilities/long-tail.csv?raw=1");
    expect(raw.body).toContain(`,"'=cmd|' /C calc'!A0",`);
    const json = await h.get(VIEWER, "/vulnerabilities/long-tail.json?exploited=none");
    expect(json.headers["content-type"]).toBe("application/json; charset=utf-8");
    expect(JSON.parse(json.body)).toHaveLength(2);
    expect(JSON.parse((await h.get(VIEWER, "/vulnerabilities/long-tail.json?kind=image")).body)).toEqual([]);
  });

  it("a download with no data to draw from is a not-found, never an empty file", async () => {
    const h = await harness(null);
    expect((await h.get(VIEWER, "/vulnerabilities/long-tail.csv")).status).toBe(404);
  });
});
