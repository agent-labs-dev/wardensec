import { describe, expect, it } from "vitest";
import { sweep } from "../redact/redact.js";
import { identifierReason, identifierShape } from "../rules/identifier-shapes.js";
import {
  DASH_ACCT_A,
  DASH_RUN_ID,
  dashboardInput,
  dashFid,
  emptyDashboardInput,
  HOSTILE_NAMES,
} from "./__fixtures__/dashboard.js";
import { escHtml, MAX_ROWS, renderDashboard, sweepDashboardInput } from "./dashboard.js";
import { DashboardInput } from "./dashboard-types.js";
import { copyFor } from "./templates.js";

const CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`;
const SECTIONS = [
  "Needs a look today",
  "Open board",
  "Unobserved",
  "Suppressed",
  "Suppressions expiring",
  "Fixed today",
  "Coverage",
  "Trend",
  "Runs",
];

const parse = (input = dashboardInput()) => DashboardInput.parse(input);
const hrefs = (page: string) => [...page.matchAll(/href="([^"]*)"/g)].map((m) => m[1] ?? "");
const order = (page: string, needles: readonly string[]) => needles.map((n) => page.indexOf(n));
const ascending = (xs: readonly number[]) => xs.every((x, i) => x >= 0 && (i === 0 || x > (xs[i - 1] ?? -1)));

describe("the board", () => {
  it("renders both pages with the sections in order and the title the contract names", () => {
    const input = parse();
    const { index, run } = renderDashboard(input);
    expect(index).toContain("<title>Warden AI board — wardensec</title>");
    expect(run).toContain("<title>Warden AI board — wardensec</title>");
    expect(
      ascending(
        order(
          index,
          SECTIONS.map((s) => `<h2>${s}</h2>`),
        ),
      ),
    ).toBe(true);
    expect(
      ascending(
        order(
          run,
          ["Needs a look today", "Coverage", "Fixed today", "Still open and critical"].map((s) => `<h2>${s}</h2>`),
        ),
      ),
    ).toBe(true);
    expect(index).toContain(`<code>${DASH_RUN_ID}</code>`);
    expect(index).toContain(escHtml(input.trust_line));
    expect(index).toContain(escHtml(input.consequence_line ?? ""));
    expect(index).toContain(escHtml(input.model_line ?? ""));
    for (const l of [...input.config_lines, ...input.declared_lines]) expect(index).toContain(escHtml(l));
    expect(index).toContain("model: 1 asked · 3 verified · 0 disputed · 1 unsettled · 3 calls $0.46");
  });

  it("carries the four links from config and nothing else as a URL", () => {
    const input = parse();
    const { index, run } = renderDashboard(input);
    for (const page of [index, run]) {
      const urls = hrefs(page);
      expect(urls.length).toBeGreaterThan(0);
      for (const u of urls) {
        expect(u).toMatch(
          /^https:\/\/(?:us-east-1\.console\.aws\.amazon\.com\/s3\/object\/wardensec-state-123456789012-abcdefgh\?prefix=wardensec\/wardensec\/|signin\.aws\.amazon\.com\/switchrole\?account=123456789012&amp;roleName=wardensec-analyst&amp;displayName=wardensec-analyst$|github\.invalid\/your-org\/wardensec\/tree\/main\/runbooks$)/,
        );
      }
    }
    expect(index).toContain(`href="${escHtml(input.links.run_page_url)}"`);
    expect(run).toContain(`href="${escHtml(input.links.board_url)}"`);
    expect(index).toContain(">switch role</a>");
  });

  it("escapes every estate string and shows it only escaped", () => {
    const { index, run } = renderDashboard(parse());
    const hostile = [HOSTILE_NAMES.script, HOSTILE_NAMES.quotes, HOSTILE_NAMES.arn, HOSTILE_NAMES.long];
    for (const page of [index, run]) {
      for (const name of hostile) {
        expect(page).not.toContain(name);
        expect(page).toContain(escHtml(name));
      }
      expect(page).not.toMatch(/<script/i);
      expect(page).toContain("&lt;script&gt;alert(&#39;board&#39;)&lt;/script&gt;");
      expect(page).toContain(escHtml("payments-prod-cluster/admin-<x>"));
    }
    // The tag delimiters are data here, not a frame: they render as themselves inside escaped text.
    expect(index).toContain(escHtml(HOSTILE_NAMES.tags));
  });

  it("is self-contained: the CSP and referrer metas, no script, no external resource", () => {
    const { index, run } = renderDashboard(parse());
    for (const page of [index, run]) {
      expect(page).toContain(CSP);
      expect(page).toContain(`<meta name="referrer" content="no-referrer">`);
      expect(page).not.toMatch(/<script/i);
      expect(page).not.toMatch(/<link\b/i);
      expect(page).not.toMatch(/<img\b/i);
      expect(page).not.toMatch(/\bsrc=/i);
      expect(page).not.toMatch(/url\(/i);
      expect(page).not.toMatch(/@import/i);
      expect(page).not.toMatch(/\bon[a-z]+="/i);
    }
  });

  it("sweeps the finished page: a private key and a key id, in prose or as a name, are elided and counted", () => {
    const input = dashboardInput();
    const key = "AKIAABCDEFGH01234589";
    const own = "AKIAABCDEFGH01234590";
    const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
    const first = input.findings[0];
    if (first === undefined) throw new Error("fixture has findings");
    first.observed = `${first.observed} key ${key}`;
    first.agent = `${first.agent ?? ""}\n${pem}`;
    // No board field shows a key id, an access key's own name included.
    first.resources = [
      { type: "AWS::IAM::AccessKey", handle: "res-991", name: own },
      { type: "AWS::IAM::User", handle: "res-992", name: key },
    ];
    const clean = renderDashboard(parse(dashboardInput()));
    expect(clean.elided.aws_access_key_id).toBeUndefined();
    expect(clean.elided.pem).toBeUndefined();
    const { index, run, elided } = renderDashboard(parse(input));
    for (const page of [index, run]) {
      // A key id in prose or in a resource name is a key like any other: withheld.
      expect(page).not.toContain(key);
      expect(page).not.toContain(own);
      expect(page).not.toContain("MIIEowIBAAKCAQEA");
      expect(page).toContain("[redacted pem]");
      expect(page).not.toContain("[REDACTED:");
    }
    expect(run).toContain("[redacted aws_access_key_id]");
    // The console reads the same per-field sweep without the page around it: the key ids are withheld there too.
    const swept = JSON.stringify(sweepDashboardInput(parse(input)));
    expect(swept).not.toContain(key);
    expect(swept).not.toContain(own);
    // Swept once on the input the two pages share: each planted value counted.
    expect(elided.aws_access_key_id).toBeGreaterThanOrEqual(2);
    expect(elided.pem).toBeGreaterThanOrEqual(1);
  });

  it("keeps the account ids and the switch-role link whole through the sweep", () => {
    const { index, run } = renderDashboard(parse());
    for (const page of [index, run]) {
      expect(page).toContain(`<span class="acct-id">${DASH_ACCT_A}</span>`);
      expect(page).toContain(`switchrole?account=${DASH_ACCT_A}&amp;roleName=`);
      expect(page).not.toContain("[redacted phone]");
      expect(page).not.toContain("[redacted");
    }
  });

  it("keeps an all-digit policy hash readable in the footer instead of redacting it as a phone number", () => {
    const input = dashboardInput();
    input.footer.policy_hash = `${"9876543210".repeat(6)}9876`;
    const { index, run, elided } = renderDashboard(parse(input));
    for (const page of [index, run]) {
      expect(page).toContain("policy <code>9876_5432_1098</code>@");
      expect(page).not.toContain("[redacted phone]");
    }
    expect(elided).toEqual({});
  });

  it("caps the page at 2000 finding rows and says what it cut", () => {
    const input = dashboardInput();
    const seed = input.findings.find((f) => f.state === "PERSISTING");
    if (seed === undefined) throw new Error("fixture has a PERSISTING finding");
    input.findings = Array.from({ length: MAX_ROWS + 100 }, (_, i) => ({ ...seed, fid: dashFid(i) }));
    const { index } = renderDashboard(parse(input));
    expect(index.match(/<tr class="sev-row-/g)?.length).toBe(MAX_ROWS);
    expect(index).toContain(
      "100 more rows are not on this page (the board caps at 2,000 rows); every finding is in the run bundle.",
    );
    const small = renderDashboard(parse());
    expect(small.index).not.toContain("more rows are not on this page");
  });

  it("is deterministic: the same input renders the same bytes", () => {
    const a = renderDashboard(parse());
    const b = renderDashboard(parse());
    expect(a.index).toBe(b.index);
    expect(a.run).toBe(b.run);
    expect(a.elided).toEqual({});
  });

  it("renders an empty board with none wording in every section, never blank", () => {
    const { index, run } = renderDashboard(parse(emptyDashboardInput()));
    for (const s of SECTIONS) expect(index).toContain(`<h2>${s}</h2>`);
    for (const line of [
      "Nothing needs a look today.",
      "The open board is empty: nothing is open.",
      "Every finding was re-checked this run.",
      "No finding is suppressed.",
      "No suppression expires within 30 days.",
      "Nothing was fixed today.",
      "Every receipt read OK.",
    ]) {
      expect(index).toContain(line);
    }
    expect(run).toContain("No critical finding is open.");
    expect(index).toContain("<b>0 new</b>");
    expect(index).not.toMatch(/<section[^>]*>\s*<h2>[^<]*<\/h2>\s*<\/section>/);
  });

  it("orders needs-a-look REOPENED first and the open board critical→info then oldest first", () => {
    const input = parse();
    const { index } = renderDashboard(input);
    const fid = (rule: string, state: string) =>
      input.findings.find((f) => f.rule_id === rule && f.state === state)?.fid ?? "";
    // REOPENED V-009 (high) before the NEW critical findings, then NEW before CHANGED.
    expect(ascending(order(index, [fid("V-009", "REOPENED"), fid("V-002", "NEW"), fid("V-013a", "CHANGED")]))).toBe(
      true,
    );
    const board = index.slice(index.indexOf("<h2>Open board</h2>"), index.indexOf("<h2>Unobserved</h2>"));
    const sevs = [...board.matchAll(/<span class="pill sev-([a-z]+)">/g)].map((m) => m[1]);
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    expect(sevs.every((s, i) => i === 0 || (rank[s ?? ""] ?? 9) >= (rank[sevs[i - 1] ?? ""] ?? 9))).toBe(true);
    const ages = [...board.matchAll(/<td class="num">([0-9,]+) d<\/td>/g)].map((m) => Number(m[1]?.replace(",", "")));
    // Within one severity the older finding is above the younger one.
    const critAges = ages.slice(0, sevs.filter((s) => s === "critical").length);
    expect(critAges).toEqual([...critAges].sort((a, b) => b - a));
  });

  it("marks verdicts with a glyph and the word, and explains each unobserved cause once", () => {
    const input = parse();
    const { index } = renderDashboard(input);
    expect(index).toContain("✓ verified");
    expect(index).toContain("✗ disputed");
    expect(index).toContain("– unsettled");
    expect(index).not.toContain("PERSISTING</span>");
    expect(index).toContain(">not re-checked</span>");
    expect(index).toContain(escHtml("the caller is the user's own session"));
    for (const cause of ["failure", "config", "policy", "build"]) expect(index).toContain(`<h3>${cause} · 1</h3>`);
    const unobserved = index.slice(index.indexOf("<h2>Unobserved</h2>"), index.indexOf("<h2>Suppressed</h2>"));
    expect(unobserved).toContain("a read in the finding&#39;s scope failed this run");
    expect(unobserved).toContain("this release of Warden does not make the read yet");
    expect(unobserved).toContain("no role change lifts it");
    // The config group carries the fix lines beside it.
    expect(unobserved).toContain(escHtml(input.config_lines[0] ?? ""));
  });

  it("quotes the reply copy for a finding and opens every needs-a-look detail on the run page", () => {
    const input = parse();
    const { index, run } = renderDashboard(input);
    const copy = copyFor({
      rule_id: "V-004",
      title: "Access key minted on another user",
      remediation_template: "R-04",
    });
    expect(index).toContain(escHtml(copy.what));
    expect(index).toContain(escHtml(copy.why));
    expect(index).toContain(`<pre>${escHtml(copy.agent)}</pre>`);
    expect(index).toContain(`(runbook ${copy.runbook})`);
    expect(run).toContain("<details open>");
    const v004 = input.findings.find((f) => f.rule_id === "V-004")?.fid ?? "";
    expect(run).toContain(`<code>warden show ${v004}</code>`);
  });

  it("links the last 30 runs to their pages and bundles, and only a ULID-shaped id becomes a URL", () => {
    const input = dashboardInput();
    const odd = input.history.runs[35];
    if (odd === undefined) throw new Error("fixture has 40 runs");
    odd.run_id = "not-a-ulid/../x";
    const { index } = renderDashboard(parse(input));
    const pages = hrefs(index).filter((u) => /\/dashboard\/runs\/[0-9A-HJKMNP-TV-Z]{26}\.html$/.test(u));
    // 29 trend rows keep a link (run 35 lost its id), plus the header's own link to today's page.
    expect(pages.length).toBe(30);
    expect(index).not.toContain("not-a-ulid/../x.html");
    expect(index).toContain(escHtml("not-a-ulid/../x"));
    expect(index.match(/<tr><td>2026-/g)?.length).toBe(30);
    expect(index).toContain('class="barfill" style="width:100%"');
  });

  it("renders a suppression owner as the local part only, never an address", () => {
    const { index, run } = renderDashboard(parse());
    for (const page of [index, run]) {
      expect(page).not.toContain("example.invalid");
      expect(page).not.toContain("[redacted email]");
    }
    expect(index).toContain("owner:someone");
    expect(index).toContain("renew by signing a new decision in the console");
  });

  it("prints severity with its word and the coverage ratios with the failed receipts", () => {
    const { index } = renderDashboard(parse());
    expect(index).toContain('<span class="pill sev-critical">CRITICAL</span>');
    expect(index).toContain('<span class="num">16/17</span><span class="muted">regions</span>');
    expect(index).toContain("controls: 8 pass · 1 fail · 0 n/a");
    expect(index).toContain("AccessDenied");
    expect(index).toContain("Throttled");
    expect(index).toContain(escHtml(HOSTILE_NAMES.cluster));
  });
});

describe("the board: a hit is bounded by its field", () => {
  it("one PEM header in a resource name elides that name and nothing else", () => {
    const input = dashboardInput();
    const first = input.findings.find((f) => f.state === "NEW");
    if (first === undefined || first.resources[0] === undefined) throw new Error("fixture");
    first.resources[0].name = "-----BEGIN A-----";
    const pages = renderDashboard(DashboardInput.parse(input));
    expect(pages.elided.pem ?? 0).toBeGreaterThan(0);
    expect(pages.index).toContain("<h2>Open board</h2>");
    expect(pages.index).toContain("</html>");
    expect(pages.index).toContain("[redacted pem]");
    expect(pages.index).not.toContain("-----BEGIN A-----");
    // The rows after the hit are still there.
    expect(pages.index).toContain(escHtml(HOSTILE_NAMES.cluster));
  });

  it("an account id in the account column survives the per-string sweep", () => {
    const pages = renderDashboard(DashboardInput.parse(dashboardInput()));
    expect(pages.index).toContain(DASH_ACCT_A);
    expect(pages.elided.phone ?? 0).toBe(0);
  });

  it("says how many findings never reached the page", () => {
    const input = dashboardInput();
    input.findings_truncated = 4321;
    const pages = renderDashboard(DashboardInput.parse(input));
    expect(pages.index).toContain("4,321 more findings are in the run bundle only");
  });
});

describe("the board: the account mark cannot be forged", () => {
  it("a name carrying the placeholder sequence is not read back as an account id", () => {
    const input = dashboardInput();
    const first = input.findings.find((f) => f.state === "NEW");
    if (first === undefined || first.resources[0] === undefined) throw new Error("fixture");
    first.resources[0].name = "forged-\u00000\u0000-name";
    const pages = renderDashboard(DashboardInput.parse(input));
    expect(pages.index).toContain("forged-0-name");
    expect(pages.index).not.toContain(`forged-${DASH_ACCT_A}-name`);
  });
});

describe("the board: a rule's first run has a table of its own", () => {
  // BASELINE is an open state, and the digest's own words say "every one of them is on the weekly board and in the
  // board linked in the footer, worst first". Needs-a-look selects REOPENED/NEW/CHANGED and the open board selects
  // PERSISTING/OPEN, so a first run's whole backlog — well over a hundred findings on a real estate — was routed into
  // a state neither table could show, on the page the footer links.
  const withBaseline = () => {
    const input = dashboardInput();
    const seed = input.findings[0];
    if (seed === undefined) throw new Error("no findings");
    input.findings = [
      ...input.findings,
      { ...seed, fid: "f/BASECRIT01", state: "BASELINE", severity: "critical", rule_id: "V-041" },
      { ...seed, fid: "f/BASEHIGH01", state: "BASELINE", severity: "high", rule_id: "V-041" },
      { ...seed, fid: "f/BASEMED001", state: "BASELINE", severity: "medium", rule_id: "V-041" },
      { ...seed, fid: "f/BASELOW001", state: "BASELINE", severity: "low", rule_id: "V-041" },
    ];
    return DashboardInput.parse(input);
  };

  it("lists every BASELINE row on the page the footer links, and on the run page", () => {
    const { index, run } = renderDashboard(withBaseline());
    for (const fid of ["f/BASECRIT01", "f/BASEHIGH01", "f/BASEMED001", "f/BASELOW001"]) {
      expect(index, `index ${fid}`).toContain(fid);
      expect(run, `run ${fid}`).toContain(fid);
    }
    expect(index).toContain("<h2>First run of a check</h2>");
    expect(run).toContain("<h2>First run of a check</h2>");
  });

  it("says nothing at all when no check ran for the first time", () => {
    const { index, run } = renderDashboard(parse());
    expect(index).not.toContain("First run of a check");
    expect(run).not.toContain("First run of a check");
  });
});

describe("the board: a section heading is printed once", () => {
  it("drops the reply's own heading line from the config-change list", () => {
    const input = dashboardInput();
    input.config_lines = ["What needs a config change", ...input.config_lines];
    const pages = renderDashboard(DashboardInput.parse(input));
    const body = pages.index.slice(pages.index.indexOf("<header>"), pages.index.indexOf("</header>"));
    expect(body.split("What needs a config change").length - 1).toBe(1);
  });
});

describe("the account ids held out of the sweep", () => {
  // The hold-out one id at a time, as the board's rule states it: each id in sorted order takes its place's number, the
  // world ranges are numbered after them, and every mark is put back in that order.
  function onePerId(s: string, ids: readonly string[], elided: Record<string, number>, kind?: string): string {
    let text = s.replace(/[^\P{Cc}\n\t]|\p{Cf}/gu, "");
    const marks: string[] = [];
    for (const id of ids) {
      text = text.replace(new RegExp(`(?<![0-9])${id}(?![0-9])`, "g"), `\u0000${marks.length}\u0000`);
      marks.push(id);
    }
    text = text.replace(/(?<![\w.:])(?:0\.0\.0\.0|::)\/0(?![\w/])/g, (cidr) => `\u0000${marks.push(cidr) - 1}\u0000`);
    const shape = identifierShape(s, kind);
    const swept = sweep(text, shape === undefined ? {} : { keep: ["high_entropy"] });
    for (const [k, v] of Object.entries(swept.counts)) elided[k] = (elided[k] ?? 0) + v;
    if (shape !== undefined && swept.hits === 0 && identifierReason(s, shape) !== undefined) {
      elided.high_entropy = (elided.high_entropy ?? 0) + 1;
      return "[redacted high_entropy]";
    }
    let out = swept.text.replace(/\[REDACTED:([a-z0-9_]+)\]/g, "[redacted $1]");
    marks.forEach((id, i) => {
      out = out.split(`\u0000${i}\u0000`).join(id);
    });
    return out;
  }

  it("reads hostile strings exactly as one scan per id does, over fifty accounts", () => {
    const ids = Array.from({ length: 50 }, (_, i) => String(100_000_000_000 + i * 7_654_321_987));
    const [a, b, last] = [ids[0], ids[1], ids[49]] as [string, string, string];
    const stranger = "999999999999";
    const key = ["AKIA", "ABCDEFGH01234589"].join("");
    const token = ["Zx9Qw2Lm7Rt4", "Yp1Vb8Nc3Kd6Hf5Gs0Ja"].join("");
    const pieces = [
      ...[a, b, last, stranger, key, token, "0.0.0.0/0", "::/0", "10.1.2.3", "ops@example.com", "secret="],
      ...["\u0000", "\u00000\u0000", "\u000049\u0000", "\u0007", "\u200b", "\u202e", "\n", "\t"],
      ...["$&", "$1", "$`", "\\", "[REDACTED:phone]", "[redacted phone]", "arn:aws:iam::", ":role/", "+", "(", ")"],
      ...["0", "5", "49", "50", "x", "-", ".", "/", " ", "_", ":", "@", "=", "\u0661", "\uff11", "\u{1f525}", "\ud800"],
    ];
    const strings = [
      `${a}${b}`,
      `${a} ${b}`,
      `${a}\u0000${b}`,
      `${a}\u200b5`,
      `5${a}`,
      `${a}5${b}`,
      `${a}\u00005\u0000${b}`,
      `\u000049\u0000 ${last}`,
      `0.0.0.0/0 ${a} ::/0 ${last} 0.0.0.0/0`,
      `${stranger} ${a} +1 ${stranger}`,
      `secret ${a}${token}${token}`,
      `://${a}:${b}@${last}`,
      `arn:aws:iam::${a}:role/${token}`,
    ];
    // A fixed sequence, so a failure is the same failure on every run.
    let seed = 20_241_019;
    const next = (n: number) => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return Math.floor((seed / 2_147_483_648) * n);
    };
    for (let i = 0; i < 1_500; i++) {
      strings.push(Array.from({ length: 1 + next(9) }, () => pieces[next(pieces.length)]).join(""));
    }
    const base = emptyDashboardInput();
    const seedFinding = dashboardInput().findings[0];
    const account = base.accounts[0];
    if (seedFinding === undefined || account === undefined) throw new Error("the fixture has a finding and an account");
    const kinds = ["AWS::IAM::Role", "AWS::IAM::AccessKey", "AWS::EC2::Instance"];
    const input: DashboardInput = {
      ...base,
      accounts: ids.map((id) => ({ ...account, id })),
      coverage: { ...base.coverage, receipts: [] },
      known_good_candidates: [],
      findings: strings.map((text, i) => ({
        ...seedFinding,
        account: { ...seedFinding.account, id: ids[i % ids.length] as string },
        observed: text,
        resources: [{ type: kinds[i % kinds.length] as string, handle: "res-1", name: text }],
      })),
    };
    const got = sweepDashboardInput(input).findings;
    const counted: Record<string, number> = {};
    strings.forEach((text, i) => {
      expect(got[i]?.observed, JSON.stringify(text)).toBe(onePerId(text, ids, counted));
      expect(got[i]?.resources[0]?.name, JSON.stringify(text)).toBe(
        onePerId(text, ids, counted, kinds[i % kinds.length]),
      );
    });
    // The strings reach both sides of the rule: values withheld, and ids that stay.
    expect(Object.keys(counted).length).toBeGreaterThan(4);
    expect(got.some((f) => f.observed.includes(last))).toBe(true);
  });
});
