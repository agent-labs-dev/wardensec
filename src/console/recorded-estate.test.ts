import { describe, expect, it } from "vitest";
import { LANE_RULE_WHAT } from "../lane/rules/index.js";
import { type EvidenceKind, KIND_COLLECTOR } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import { ulid } from "../model/ulid.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import { DashboardInput } from "../render/dashboard-types.js";
import { loadCatalog } from "../rules/catalog.js";
import { RULES } from "../rules/index.js";
import { PASS_THROUGH } from "../rules/pass-through.js";
import { recordRiskRanking } from "../run/risk-ranking.js";
import { ruleSummary } from "../run/rule-summary.js";
import {
  ESTATE_ACCOUNT,
  ESTATE_FINDINGS,
  IDENTIFIERS,
  PLANTED_SECRET,
  PROVIDER_CRITICAL,
  PROVIDER_HIGH,
  PROVIDER_ROWS,
  PROVIDER_TYPES,
  recordedEstate,
  recordedEstateRun,
} from "./__fixtures__/recorded-estate.js";
import { SEVERITIES } from "./findings-query.js";
import { basisOf, isPassThrough } from "./model/provenance.js";
import { scanCountsOf } from "./model/scan-counts.js";
import { manifestStub, NOW } from "./pages/__fixtures__/console.js";
import { renderFinding, severityExplanation } from "./pages/finding.js";
import { isOpen, renderFindings } from "./pages/findings.js";
import { boardGroups } from "./pages/now.js";
import { renderOverview } from "./pages/overview.js";
import { postureFactsBand, scanRiskCard } from "./pages/posture.js";
import { renderRulePage } from "./pages/rule.js";
import { buildRuleBook, renderRulesPage, rulePartition } from "./pages/rules.js";
import { PROVENANCE_WORDS } from "./words/provenance.js";
import { alertType } from "./words/row.js";
import { BOOK_WORDS, RULE_UNAVAILABLE_WORDS } from "./words/rules.js";
import { sourceWords } from "./words/unread.js";

// The whole of detection judged on one recorded estate of at least 500 findings: provider alerts counted apart from
// Warden's own, every grade and rank naming the inputs that fired, every rule that cannot run naming its missing input
// and next step, and no AWS identifier withheld by the secret check while a real secret still is.

const board = sweepDashboardInput(DashboardInput.parse(recordedEstate()));
const rows = board.findings;
const open = rows.filter((f) => isOpen(f));
const provider = open.filter(isPassThrough);
const q = (s: string) => new URLSearchParams(s);
const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");
const GD = PASS_THROUGH[0] as (typeof PASS_THROUGH)[number];

describe("the recorded estate", () => {
  it("holds at least 500 findings, the provider's alerts among them", () => {
    expect(rows.length).toBe(ESTATE_FINDINGS);
    expect(rows.length).toBeGreaterThanOrEqual(500);
    expect(rows.filter(isPassThrough)).toHaveLength(PROVIDER_ROWS);
  });
});

describe("provider pass-through alerts are counted apart from Warden's own findings", () => {
  const c = scanCountsOf(board);

  it("keeps the provider's critical and high out of Warden's headline counts", () => {
    expect(c.provider).toBe(provider.length);
    expect(c.providerBy.critical).toBe(PROVIDER_CRITICAL);
    expect(c.providerBy.high).toBe(PROVIDER_HIGH);
    expect(c.wardenBy.critical).toBe(c.openBy.critical - PROVIDER_CRITICAL);
    expect(c.wardenBy.high).toBe(c.openBy.high - PROVIDER_HIGH);
  });

  it("says so on Home, Findings and Risks", () => {
    const apart = `${provider.length} ${GD.provider} alerts to triage`;
    const home = text(boardGroups(board, ""));
    expect(home).toContain(`${c.open - c.provider} open from`);
    expect(home).toContain(`${c.wardenBy.critical} critical, ${c.wardenBy.high} high`);
    expect(home).toContain(`Apart from these: ${apart}, ${PROVIDER_CRITICAL} graded critical by ${GD.provider}.`);
    const findings = text(renderFindings(board, q("")).body);
    expect(findings).toContain(`${c.wardenBy.critical} critical`);
    expect(findings).toContain(`${apart} (${PROVIDER_CRITICAL} graded critical by ${GD.provider})`);
    const risks = text(
      postureFactsBand({
        boardFailed: false,
        openFindings: c.open,
        openBySeverity: c.openBy,
        coverage: null,
        liveLag: { kind: "absent" } as never,
        hourlyFailure: null,
        scanCounts: c,
        board,
      }),
    );
    expect(risks).toContain(`${c.wardenBy.critical} critical · ${apart}`);
  });

  it("folds the provider's alerts to one row per provider type on Findings, and one row per rule By rule", () => {
    const typesOn = (html: string) =>
      [...html.matchAll(/data-check="([^"]*)"/g)].flatMap(
        ([, title = ""]) => alertType({ rule_id: GD.rule, title }) ?? [],
      );
    const types = typesOn(renderFindings(board, q("")).body);
    expect(new Set(types).size).toBe(types.length);
    expect(types.length).toBeLessThanOrEqual(PROVIDER_TYPES.length);
    // The provider rule's own list: one row per provider type, each folding its records.
    const typeRows = typesOn(renderFindings(board, q(`rule=${GD.rule}`)).body);
    expect(typeRows).toHaveLength(PROVIDER_TYPES.length);
    expect(new Set(typeRows)).toEqual(new Set(PROVIDER_TYPES));
    const byRule = renderFindings(board, q("view=rule")).body;
    const ruleRows = [...byRule.matchAll(/data-check="([^"]*)"/g)].length;
    const groups = [...byRule.matchAll(/data-group="(r-[^"]+)"/g)].map((m) => m[1]);
    expect(new Set(groups).size).toBe(groups.length);
    expect(ruleRows).toBe(groups.length);
    expect(byRule).toContain(
      `All ${rows.filter((f) => f.rule_id === GD.rule && isOpen(f)).length} findings of ${GD.rule}`,
    );
  });
});

describe("Overview counts the estate the way Findings opens it", () => {
  const body = renderOverview({ board, manifest: manifestStub(), now: NOW }).body;
  const tiles = new Map(
    [
      ...body.matchAll(
        /<a class="card stat" href="([^"]+)"><div class="n[^"]*">([\d,]+)<\/div><div class="l">([^<]+)<\/div><\/a>/g,
      ),
    ].map(([, href, n, label]) => [
      label,
      { href: (href ?? "").replaceAll("&amp;", "&"), n: Number((n ?? "").replace(/,/g, "")) },
    ]),
  );

  it("draws the provider's alerts on their own tile and Warden's own on the severity tiles and chart", () => {
    expect(tiles.get(`${GD.provider} alerts to triage`)?.n).toBe(provider.length);
    expect(provider.length).toBe(PROVIDER_ROWS);
    const own = open.filter((f) => !isPassThrough(f));
    const chart = SEVERITIES.map(
      (sev) => `${own.filter((f) => f.severity === sev).length.toLocaleString("en-US")} ${sev}`,
    );
    expect(body).toContain(`aria-label="${chart.join(", ")}"`);
    expect(text(body)).toContain(PROVENANCE_WORDS.provider_alerts(provider.length, PROVIDER_CRITICAL, GD.provider));
  });

  // Specified here from the recorded findings, not by the product's filters: an open state is one a finding still
  // stands in (new, changed, reopened, persisting, open or baseline); the provider's alerts are the GuardDuty rule's
  // rows; nothing in the estate is parked.
  const OPEN_SPEC = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN", "BASELINE"]);
  const recorded = recordedEstateRun().findings;
  const spec = (sev: string, source: "warden" | "provider") =>
    recorded.filter(
      (f) =>
        OPEN_SPEC.has(f.state) &&
        (source === "provider") === (f.rule_id === GD.rule) &&
        (source === "provider" || f.severity.assigned === sev),
    );

  // The estate's open populations, pinned: Warden's own by severity, and the provider's alerts. A fixture change that
  // moves one must change these numbers here, on purpose.
  const PINNED: Readonly<Record<(typeof SEVERITIES)[number], number>> = {
    critical: 32,
    high: 116,
    medium: 130,
    low: 38,
    info: 37,
  };
  const ids = (rows: readonly { finding_id: string }[]) => rows.map((f) => f.finding_id).sort();
  // Every finding a link opens, across all its pages.
  const opened = (href: string): string[] => {
    const out: string[] = [];
    for (let page = 1; page < 50; page++) {
      const body = renderFindings(board, q(`${href.split("?")[1] ?? ""}&view=all&page=${page}`)).body;
      out.push(
        ...[...body.matchAll(/<a href="\/(f\/[1-9A-HJ-NP-Za-km-z]{10})" class="row/g)].map((m) => m[1] as string),
      );
      if (!body.includes('rel="next"')) break;
    }
    return out.sort();
  };

  it("holds the pinned populations", () => {
    for (const sev of SEVERITIES) expect(spec(sev, "warden").length, sev).toBe(PINNED[sev]);
    expect(spec("", "provider").length).toBe(PROVIDER_ROWS);
    // Walk an unfiltered multi-page view (>500 rows) so the pagination loop genuinely follows rel="next".
    let pages = 0;
    const allIds: string[] = [];
    for (let page = 1; page < 50; page++) {
      const body = renderFindings(board, q(`view=all&page=${page}`)).body;
      pages += 1;
      allIds.push(
        ...[...body.matchAll(/<a href="\/(f\/[1-9A-HJ-NP-Za-km-z]{10})" class="row/g)].map((m) => m[1] as string),
      );
      if (!body.includes('rel="next"')) break;
    }
    expect(pages).toBeGreaterThanOrEqual(2);
    expect(allIds.sort()).toEqual(ids(recorded));
  });

  it("counts on every tile its pinned population, and its link opens exactly those findings", () => {
    for (const sev of SEVERITIES) {
      const tile = tiles.get(`open ${sev}`);
      expect(tile?.n, sev).toBe(PINNED[sev]);
      expect(opened(tile?.href ?? ""), sev).toEqual(ids(spec(sev, "warden")));
    }
    const alerts = tiles.get(`${GD.provider} alerts to triage`);
    expect(alerts?.n).toBe(PROVIDER_ROWS);
    expect(opened(alerts?.href ?? "")).toEqual(ids(spec("", "provider")));
  });

  it("counts on every Findings severity chip its pinned population, and its link opens exactly those findings", () => {
    const page = renderFindings(board, q("")).body;
    const chips = [
      ...page.matchAll(/data-(?:sev|source)="([a-z]+)" href="([^"]+)">[\s\S]*?<span class="count">([\d,]+)/g),
    ].map(([, key, href, n]) => ({
      key: key as string,
      href: (href ?? "").replaceAll("&amp;", "&"),
      n: Number((n ?? "").replace(/,/g, "")),
    }));
    expect(Object.fromEntries(chips.map((c) => [c.key, c.n]))).toEqual({ ...PINNED, provider: PROVIDER_ROWS });
    for (const c of chips) {
      const want = c.key === "provider" ? spec("", "provider") : spec(c.key, "warden");
      expect(opened(c.href), c.key).toEqual(ids(want));
    }
  });
});

describe("every grade and rank names the inputs that fired", () => {
  it("ranks the recorded findings by their own exposure and attack case, and the rendered cards keep that order", () => {
    const run = recordedEstateRun();
    const artifacts = {
      manifest: { profile: "full", started: "2026-09-10T06:00:00Z", coverage: { receipts: [] } },
      findings: run.findings,
      events: [],
      extra: new Map(),
    };
    const hash = "a".repeat(64);
    const cases = {
      cases: [
        {
          case: { case_id: "b".repeat(64), status: "active_attack", findings: [run.ranked.attacked] },
          case_sha256: hash,
        },
      ],
    };
    const ranking = recordRiskRanking(
      artifacts as never,
      cases as never,
      { cases: [{ case_sha256: hash, status: "active_attack" }] } as never,
      run.evidence,
    );
    if (ranking === undefined) throw new Error("no ranking");
    // Specified: among the open criticals, internet exposure first, then access from outside, then the attack case.
    const order = [run.ranked.internet, run.ranked.outside, run.ranked.attacked];
    expect(ranking.posture.slice(0, 3).map((p) => p.finding_ids[0])).toEqual(order);
    const html = ranking.posture.map((p) => scanRiskCard(p)).join("");
    const at = order.map((id) => html.indexOf(`data-key="p/${id.slice(2)}"`));
    expect(at.every((n) => n >= 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    const card = (id: string) =>
      text(html.slice(html.indexOf(`data-key="p/${id.slice(2)}"`)).split("</article>")[0] ?? "");
    expect(card(run.ranked.internet)).toContain("internet exposure");
    expect(card(run.ranked.outside)).toContain("access from outside the account");
    expect(card(run.ranked.attacked)).toContain("an active attack case");
    // Every other card names its grade, and none claims a factor its findings do not record.
    for (const [i, p] of ranking.posture.entries()) {
      const words = card(p.finding_ids[0] as string);
      expect(words.toLowerCase(), p.story_id).toContain(` ${p.severity.word} · `);
      expect(words, p.story_id).not.toContain("ranks here");
      if (i < 3) continue;
      expect(words, p.story_id).not.toMatch(/internet exposure|access from outside|active attack case/);
    }
  });

  it("names the provider's score and the mapping on every pass-through grade, and tags how sure Warden is", () => {
    for (const f of provider.filter((x) => x.severity !== "info")) {
      const score = f.severity === "critical" ? 9.6 : 7.4;
      const stored = {
        finding_id: f.fid,
        rule_id: f.rule_id,
        severity: { floor: f.severity, ceiling: f.severity, assigned: f.severity, reasons: [] },
        facts: { check: GD.check, native_provider: "guardduty", gd_severity: score },
        account: ESTATE_ACCOUNT,
        region: "us-east-1",
      } as unknown as Pick<Finding, "finding_id" | "rule_id" | "severity" | "facts" | "account" | "region">;
      const why = text(severityExplanation(f, stored));
      expect(why, f.fid).toContain(`because ${GD.provider} scored it ${score}`);
      expect(why, f.fid).toContain("7 to below 9 to High and 9 and above to Critical");
      expect(why, f.fid).not.toContain("Its range is that one grade");
    }
    const kinds = new Set(rows.map(basisOf));
    expect(kinds).toEqual(new Set(["confirmed", "provider", "inferred"]));
  });

  it("says on a finding's page and on its row what is not Warden's own, and nothing about what is", () => {
    for (const basis of ["confirmed", "provider", "inferred"] as const) {
      const finding = rows.find((x) => basisOf(x) === basis);
      if (finding === undefined) throw new Error(`no ${basis} row`);
      const { body } = renderFinding({ board, finding, runs: [], role: "viewer", intent: null, now: NOW });
      const top = text(/<div class="row-promise">([\s\S]*?)<\/div>/.exec(body)?.[1] ?? "");
      expect(top.includes(`From ${GD.provider}, not confirmed by Warden`), basis).toBe(basis === "provider");
      expect(body, basis).not.toMatch(/How sure|Provider claim|Inferred/);
    }
    const all = renderFindings(board, q("view=all")).body;
    const drawn = [...all.matchAll(/<a href="\/f\/[^"]+" class="row[^>]*data-basis="([a-z]+)"[^>]*>([\s\S]*?)<\/a>/g)];
    expect(drawn.length).toBeGreaterThan(0);
    for (const [, basis, row = ""] of drawn) {
      expect(["confirmed", "provider", "inferred"]).toContain(basis);
      expect(text(row).includes(`From ${GD.provider}, not confirmed by Warden`)).toBe(basis === "provider");
      expect(text(row)).not.toMatch(/Confirmed|Provider claim|Inferred/);
    }
  });
});

describe("every rule that cannot run names its missing input and next step", () => {
  // The run recorded each check skipped for its last declared input: the cause must name that input, not any other
  // source the rule reads, the rule's first among them.
  // On ECS no in-cluster read happens, so a check that needs one records those inputs missing, as a real run would.
  const inCluster = (need: string) => KIND_COLLECTOR[need as EvidenceKind] === "k8s";
  const lastNeed = (needs: readonly string[]) => (needs.some(inCluster) ? needs.filter(inCluster) : needs.slice(-1));
  const skipped = RULES.flatMap((rule) =>
    rule.checks === undefined
      ? [{ rule_id: rule.id, missing: lastNeed(rule.needs) }]
      : rule.checks.map((c) => ({ rule_id: rule.id, check: c.id, missing: lastNeed(c.needs) })),
  ) as Parameters<typeof ruleSummary>[0]["engine"]["skipped"];
  // The run's own reads, as its board stores them: the bucket read refused and the EC2 read cut short, in eu-west-1.
  // V-046 lacked its advisory knowledge, which no collector reads.
  const RUN = ulid(Date.parse("2026-09-10T06:00:00Z"), new Uint8Array(10));
  const runBoard = {
    ...board,
    run: { ...board.run, run_id: RUN },
    coverage: {
      ...board.coverage,
      receipts: [
        { collector: "s3", account: ESTATE_ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" },
        { collector: "ec2", account: ESTATE_ACCOUNT, region: "eu-west-1", status: "FAILED", reason: "Timeout" },
      ],
    },
  } as typeof board;
  const summary = ruleSummary({
    run_id: RUN,
    vulnKnowledgeMissing: true,
    rules: RULES,
    engine: { needs: [], skipped, unobserved: [], errors: [], evaluated: [] },
    findings: [],
    ms: new Map(),
  });
  // Independent of the console: the kind-to-source table the collectors are declared by.
  const blockedBy = (id: string): Set<string> =>
    new Set(
      skipped
        .filter((l) => l.rule_id === id)
        .flatMap((l) =>
          l.missing.map((need) =>
            need.startsWith("ev:") ? "cloudtrail-events" : KIND_COLLECTOR[need as EvidenceKind],
          ),
        )
        .filter((c): c is NonNullable<typeof c> => c !== null && c !== undefined),
    );
  const bookInput = {
    now_ms: Date.parse("2026-09-10T07:00:00Z"),
    catalog: loadCatalog(),
    registry: RULES,
    laneWhat: LANE_RULE_WHAT,
    board: runBoard,
    runs: [{ at_ms: Date.parse("2026-09-10T06:00:00Z"), ...summary }],
    lane: [],
    live: { kind: "none" },
    fold: null,
    packs: [],
    ecs: true,
  } satisfies Parameters<typeof buildRuleBook>[0];
  const book = buildRuleBook(bookInput);

  it("gives each one a cause and a step, and says no setting can where the hosting cannot", () => {
    const unavailable = book.rows.filter((r) => r.status === "unavailable");
    expect(unavailable.length).toBeGreaterThan(0);
    for (const r of unavailable) {
      expect(r.unavailable?.input, r.id).toMatch(/\S/);
      expect(r.unavailable?.why, r.id).toMatch(/\S/);
      expect(r.unavailable?.next.text, r.id).toMatch(/\S/);
      if (r.collectors.includes("k8s" as never)) {
        expect(r.unavailable?.hosting, r.id).toBe(true);
        expect(r.unavailable?.next.text, r.id).toBe(RULE_UNAVAILABLE_WORDS.not_possible);
      }
    }
    const listed: string[] = [];
    let query = "";
    const visited = new Set<string>();
    while (!visited.has(query)) {
      visited.add(query);
      const page = renderRulesPage(book, q(query), false).body;
      for (const [row] of page.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/g)) {
        if (row.includes("data-rule-unavailable")) listed.push(/<code>([^<]+)<\/code>/.exec(row)?.[1] ?? "");
      }
      const next = /rel="next" href="\/rules\?(page=\d+)#rule-list"/.exec(page)?.[1];
      if (!next) break;
      query = next;
    }
    expect(listed).toEqual(unavailable.map((r) => r.id));
  });

  it("names the in-cluster input and the hosting limit in How to fix, with no Tested line, on a rule that never ran", () => {
    const quiet = { ...board, findings: board.findings.filter((f) => f.rule_id !== "V-001") };
    const ecsBook = buildRuleBook({ ...bookInput, board: quiet });
    const row = ecsBook.rows.find((r) => r.id === "V-001");
    expect(row?.status).toBe("unavailable");
    expect(row?.unavailable?.hosting).toBe(true);
    const page = text(
      renderRulePage(ecsBook, row as NonNullable<typeof row>, { kind: "none" }, { keeper: false, turnOffIntent: null })
        .body,
    );
    expect(page).toContain(RULE_UNAVAILABLE_WORDS.not_possible);
    expect(page).toContain(RULE_UNAVAILABLE_WORDS.ecs_why);
    expect(page).not.toContain(BOOK_WORDS.fix_unknown);
    expect(page).not.toContain(`${BOOK_WORDS.col_tested}:`);
  });

  it("names, for each rule, the source its skipped checks were missing and that source's next step", () => {
    let narrower = 0;
    for (const r of book.rows.filter((x) => x.status === "unavailable" && x.source === "warden")) {
      const blocked = blockedBy(r.id);
      if (blocked.size === 0) continue;
      const named = [...blocked].map(sourceWords);
      if (!named.includes(sourceWords(r.collectors[0] ?? ""))) narrower += 1;
      if (blocked.has("k8s")) {
        expect(r.unavailable?.hosting, r.id).toBe(true);
        expect(r.unavailable?.next.text, r.id).toBe(RULE_UNAVAILABLE_WORDS.not_possible);
        continue;
      }
      expect(named, r.id).toContain(r.unavailable?.input);
      expect(r.unavailable?.hosting, r.id).toBe(false);
    }
    // The estate holds rules whose skipped checks miss a source other than the rule's first: the cause is per check.
    expect(narrower).toBeGreaterThan(0);
  });

  it("gives each kind of cause its own actionable step, specified per branch", () => {
    const next = (id: string) => book.rows.find((r) => r.id === id)?.unavailable?.next;
    // A read refused: the read role's permissions. A read cut short: the read budgets.
    expect(next("V-015")).toEqual({
      text: "Check the read role and account permissions in",
      linkText: expect.any(String),
      href: "/settings#w-accounts",
    });
    expect(next("V-021")?.href).toBe("/settings#w-budgets");
    // An input no collector reads: where advisory knowledge is shown.
    expect(next("V-046")?.href).toBe("/vulnerabilities");
    // No read recorded at all: the next scan, or one requested now.
    expect(next("V-006")?.href).toBe("/runs#run-now");
    // A rule with several checks: the one source its skipped bucket check missed, refused in this run.
    expect(next("V-100")?.href).toBe("/settings#w-accounts");
    // A live-event rule with no input: regional event forwarding; the recon rule: its management reads.
    const lane = book.rows.find((r) => r.source === "lane" && r.status === "unavailable" && r.id !== "LR-10");
    expect(lane?.unavailable?.next.href).toBe("/install#health");
    expect(next("LR-10")?.href).toBe("/install#parameters");
    // In-cluster reads on ECS: no setting supplies them.
    const hosted = book.rows.filter((r) => r.unavailable?.hosting === true);
    expect(hosted.length).toBeGreaterThan(0);
    for (const r of hosted) expect(r.unavailable?.next, r.id).toEqual({ text: RULE_UNAVAILABLE_WORDS.not_possible });
    // The recorded read's own Region names where the refusal was.
    expect(book.rows.find((r) => r.id === "V-015")?.unavailable?.why).toMatch(/\S/);
  });

  it("states a header whose numbers add up to every rule", () => {
    const p = rulePartition(book.rows);
    expect(p.ran + p.unavailable + p.notAdopted + p.lane + p.off).toBe(book.rows.length);
    // A live-event rule with no input counts as could not run, never as waiting for events.
    const lane = book.rows.filter((r) => r.source === "lane");
    expect(lane.some((r) => r.status === "unavailable")).toBe(true);
    expect(p.lane).toBe(lane.filter((r) => r.status !== "unavailable").length);
    expect(p.unavailable).toBe(book.rows.filter((r) => r.status === "unavailable").length);
    for (const r of lane.filter((x) => x.unavailable !== undefined)) {
      const body = renderRulePage(book, r, { kind: "none" }, { keeper: false, turnOffIntent: null }).body;
      expect(body, r.id).not.toContain(`${BOOK_WORDS.col_tested}:`);
    }
    expect(renderRulesPage(book, q(""), false).body).toContain(RULE_UNAVAILABLE_WORDS.partition(p));
  });
});

describe("the secret check withholds secrets, never identifiers", () => {
  const all = [renderFindings(board, q("view=all")).body, renderFindings(board, q("view=all&page=2")).body].join("");

  it("names every AWS identifier in its row's sentence, with both ends of a long one", () => {
    const heads = [...all.matchAll(/<span class="story-head">([\s\S]*?)<\/span><\/span><\/span><span class="c-res/g)];
    expect(heads.length).toBe(rows.length);
    const said = heads.map(([head]) => head.replace(/<[^>]+>/g, ""));
    for (const head of said) expect(head).not.toMatch(/withheld/i);
    for (const { name, shown } of IDENTIFIERS) {
      const known = name.endsWith(shown) || name.includes(`/${shown}/`) ? shown : name;
      const row = said.find((head) => head.startsWith(`‹${known.slice(0, 22)}`));
      expect(row, name).toContain(`${known.slice(-22)}›: `);
    }
    // An alert's own id is a code: it is in the link that opens it in AWS, and in no sentence.
    for (const f of provider) {
      const id = (f.resources[0]?.name ?? "").split("/").at(-1) as string;
      expect(all, f.fid).toContain(`search=id%3D${id}"`);
      expect(said.join("\n")).not.toContain(id);
    }
  });

  it("still withholds the planted secret, and says so once in words", () => {
    expect(all).not.toContain(PLANTED_SECRET);
    expect(all).not.toContain("data-withheld");
    expect(all.match(/title="The name looks like a secret, so Warden hides it\."/g)).toHaveLength(1);
  });
});
