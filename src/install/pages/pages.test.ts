import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  answer,
  awsError,
  CLUSTER,
  CONSOLE,
  daysBefore,
  type EstateOptions,
  estate,
  NOW,
  OLD_NAME_SERVERS,
  OPERATOR,
  REGION,
  SIGNER_ALIAS,
  shapeIssues,
  TG_SIGNER,
  WATCHED_CLUSTER,
  ZONE,
} from "../__fixtures__/estate.js";
import { LIMITS, runChecklist } from "../checks/index.js";
import type { CheckResult, RowId } from "../checks/types.js";
import { SATISFIED } from "../context.js";
import { CHECK, ESTATE, PAGE, RESPONSES, ROWS } from "../copy.js";
import { CHECKS_NEEDING_AN_INSIDE_READER, readEstate } from "../estate.js";
import { linkAllowed } from "../links.js";
import { renderChecklist } from "./checklist.js";
import { renderEstate } from "./estate.js";
import { escapeHtml, messagePage, pageHeaders } from "./layout.js";

const NONCE = "bm9uY2Vub25jZW5vbmNlMTIzNA==";
const FORBIDDEN_ELEMENTS = /<\s*(?:form|input|textarea|script|iframe|object|embed|select|button)\b/i;
const PICTOGRAPH = /\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Variation_Selector}|\p{Me}/u;
const SECRET_SHAPED = /xox[abprs]-|AKIA[0-9A-Z]{16}|sk-or-/;

async function page(opts: EstateOptions = {}, mode = { onlyFinish: false, openDays: 1 }) {
  const e = estate(opts);
  const results = await runChecklist(e.deps, e.ctx, mode);
  // The same rule the responder applies: past day 14 the page reads no estate, the way it runs no row but Finish.
  const found = mode.onlyFinish ? null : await readEstate(e.ctx, e.deps.settings);
  const rendered = renderChecklist(
    { settings: e.deps.settings, viewerEmail: OPERATOR, results, estate: found, ...mode },
    NONCE,
  );
  return { results, ...rendered };
}

function unescapeHtml(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function hrefs(html: string): string[] {
  return [...html.matchAll(/href="([^"]*)"/g)].map((m) => unescapeHtml(m[1] ?? ""));
}

// An estate where most rows need the operator, so most rows render a link. The edge stack registers the signer function
// itself, so an estate with no pods still has its one target.
const noPods = (input: Readonly<Record<string, unknown>>) => ({
  TargetHealthDescriptions:
    input.TargetGroupArn === TG_SIGNER ? [{ Target: { Id: SIGNER_ALIAS }, TargetHealth: { State: "healthy" } }] : [],
});

const UNFINISHED: EstateOptions = {
  hub: { parameters: { ConsoleEnabled: "false" } },
  edge: { parameters: { ReviewedCapabilities: "" } },
  signing: { visible: false },
  dns: { [`${ZONE}|NS|8.8.8.8`]: answer(OLD_NAME_SERVERS) },
  routes: {
    "cloudformation:DescribeStackSet": () => {
      throw awsError("cloudformation", "DescribeStackSet", "StackSetNotFoundException");
    },
    "iam:SimulatePrincipalPolicy": (input) => ({
      EvaluationResults: [{ EvalActionName: String((input.ActionNames as string[])[0]), EvalDecision: "allowed" }],
    }),
    "elasticloadbalancing:DescribeTargetHealth": noPods,
    "cloudwatch:GetMetricData": () => ({ MetricDataResults: [] }),
  },
};

// A first install an hour in: the edge stack exists and nothing else does.
const GREENFIELD: EstateOptions = {
  hub: null,
  hubGlobal: null,
  routes: {
    "iam:GetRole": () => {
      throw awsError("iam", "GetRole", "NoSuchEntityException", 404);
    },
    "cloudformation:DescribeStackSet": () => {
      throw awsError("cloudformation", "DescribeStackSet", "StackSetNotFoundException");
    },
    "elasticloadbalancing:DescribeTargetHealth": noPods,
    "cloudwatch:GetMetricData": () => ({ MetricDataResults: [] }),
    "organizations:ListPoliciesForTarget": () => ({ Policies: [] }),
    "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }),
  },
};

// No run has finished yet, so R13 waits for the 06:00 schedule; NOW is 10:00 UTC, twenty hours before it.
const NO_RUN_YET: EstateOptions = { metrics: { ran: [], errors: [] } };

describe("the checklist page", () => {
  it("renders no form, field, script or embedded content, whatever the rows say", async () => {
    for (const opts of [{}, UNFINISHED]) {
      const { html } = await page(opts);
      expect(FORBIDDEN_ELEMENTS.test(html)).toBe(false);
      expect(html).not.toMatch(/\son[a-z]+=|\sstyle=|javascript:/i);
    }
    const onlyFinish = await page({}, { onlyFinish: true, openDays: 15 });
    expect(FORBIDDEN_ELEMENTS.test(onlyFinish.html)).toBe(false);
    const sentences = [
      RESPONSES.unauthenticated,
      RESPONSES.listedHeaders,
      RESPONSES.keysUnavailable,
      RESPONSES.notListed("wardensec-edge"),
      RESPONSES.notFound,
      RESPONSES.methodNotAllowed,
      RESPONSES.misconfigured(["WARDEN_ALB_ARN"]),
      RESPONSES.stackMissing("wardensec-edge"),
      RESPONSES.stackUnreadable("wardensec-edge", "cloudformation", "DescribeStacks", "AccessDenied"),
      RESPONSES.failed,
    ];
    for (const sentence of sentences) {
      expect(FORBIDDEN_ELEMENTS.test(messagePage({ nonce: NONCE, heading: PAGE.title, sentence }))).toBe(false);
    }
  });

  it("links only to AWS, GitHub, Slack, this pool's sign-in page or the console itself", async () => {
    const done = await page();
    const unfinished = await page(UNFINISHED);
    const links = [...hrefs(done.html), ...hrefs(unfinished.html)];
    expect(links.length).toBeGreaterThan(6);
    for (const link of links) expect(linkAllowed(link, CONSOLE), link).toBe(true);
    expect(unfinished.withheldLinks).toEqual([]);
  });

  it("withholds a link whose host the page may not send an operator to, and says so", () => {
    const e = estate();
    const result: CheckResult = {
      id: "R1",
      status: "problem",
      summary: "Something is wrong.",
      evidence: [],
      fix: { text: "Go here.", link: "https://evil.example.net/phish" },
      observedAt: NOW.toISOString(),
    };
    const rendered = renderChecklist(
      {
        settings: e.deps.settings,
        viewerEmail: OPERATOR,
        results: [result],
        onlyFinish: false,
        openDays: 1,
        estate: null,
      },
      NONCE,
    );
    expect(rendered.withheldLinks).toEqual(["R1"]);
    expect(rendered.html).not.toContain("evil.example.net");
    expect(rendered.html).toContain(escapeHtml(PAGE.linkRefused));

    // An evidence link is held to the same list: the Finish card's hand-off may not become a way around it.
    const evidence: CheckResult = {
      id: "R13",
      status: "needs_you",
      summary: "Every step is done.",
      evidence: [
        { label: "Read in week one", value: "The first week.", link: "https://evil.example.net/docs" },
        { label: "Your console", value: "Everything lives there.", link: `https://${CONSOLE}/` },
      ],
      observedAt: NOW.toISOString(),
    };
    const handoff = renderChecklist(
      {
        settings: e.deps.settings,
        viewerEmail: OPERATOR,
        results: [evidence],
        onlyFinish: false,
        openDays: 1,
        estate: null,
      },
      NONCE,
    );
    expect(handoff.withheldLinks).toEqual(["R13"]);
    expect(handoff.html).not.toContain("evil.example.net");
    expect(handoff.html).toContain(escapeHtml(PAGE.linkRefused));
    expect(handoff.html).toContain(`href="https://${CONSOLE}/"`);
  });

  it("escapes every estate string, however hostile", async () => {
    const script = '<script>alert("m")</script>';
    const waiver = `"><img src=x onerror=alert(1)> & 'quoted'`;
    const reason = '<b>bold</b> & "x"';
    const { html } = await page({
      edge: { parameters: { ControllerDenyWaiver: waiver } },
      hub: { status: "UPDATE_ROLLBACK_COMPLETE" },
      routes: {
        "organizations:ListAccounts": () => ({
          Accounts: [
            { Id: "111111111111", Name: "example-hub" },
            { Id: "222222222222", Name: script },
          ],
        }),
        "iam:SimulatePrincipalPolicy": (input) => ({
          EvaluationResults: [{ EvalActionName: String((input.ActionNames as string[])[0]), EvalDecision: "allowed" }],
        }),
        "cloudformation:DescribeStackEvents": () => ({
          StackEvents: [{ Timestamp: daysBefore(3), ResourceStatus: "UPDATE_FAILED", ResourceStatusReason: reason }],
        }),
      },
    });
    for (const raw of [script, waiver, reason, "<img", "<b>"]) expect(html).not.toContain(raw);
    for (const raw of [script, waiver, reason]) expect(html).toContain(escapeHtml(raw));
    expect(escapeHtml(`<>&"'`)).toBe("&lt;&gt;&amp;&quot;&#39;");
  });

  it("shows no emoji and no secret-shaped value anywhere, even when the estate carries one", async () => {
    const { html, results } = await page({
      edge: { parameters: { ControllerDenyWaiver: "AKIAIOSFODNN7EXAMPLE" } },
      hub: { status: "UPDATE_ROLLBACK_COMPLETE" },
      routes: {
        "organizations:ListAccounts": () => ({ Accounts: [{ Id: "222222222222", Name: "xoxb-1111-2222-abcd" }] }),
        "iam:SimulatePrincipalPolicy": (input) => ({
          EvaluationResults: [{ EvalActionName: String((input.ActionNames as string[])[0]), EvalDecision: "allowed" }],
        }),
        "cloudformation:DescribeStackEvents": () => ({
          StackEvents: [{ ResourceStatus: "UPDATE_FAILED", ResourceStatusReason: "leaked sk-or-v1-0123456789abcdef" }],
        }),
      },
    });
    for (const result of results) expect(shapeIssues(result), result.id).toEqual([]);
    expect(SECRET_SHAPED.test(html)).toBe(false);
    expect(PICTOGRAPH.test(html)).toBe(false);
    expect(PICTOGRAPH.test((await page(UNFINISHED)).html)).toBe(false);
  });

  // The rule the loop above enforces on every row, checked directly, because the whole page passing it is only
  // meaningful if it can fail. R3 printed the capability manifest's example bindings — another account's id, hosts in
  // another region — in the same grammar as a live read, under the page sentence saying everything below was read
  // live. A line that is a declaration rather than a read says so in its label and is exempt; nothing else is.
  it("refuses an evidence value naming an account, host or region nobody read", () => {
    const row = (label: string, value: string): CheckResult => ({
      id: "R3",
      status: "done",
      summary: "fine",
      evidence: [{ label, value }],
      observedAt: NOW.toISOString(),
    });
    expect(shapeIssues(row("Writes", "s3://wardensec-state-000000000000-abcdefgh/wardensec/wardensec/*"))).toEqual([
      "Writes names account 000000000000, which nobody read",
    ]);
    expect(shapeIssues(row("Receives", "console.example.net (alb-cognito)"))).toEqual([
      "Receives names host console.example.net, which nobody read",
    ]);
    expect(shapeIssues(row("Dials", "public-keys.auth.elb.ap-southeast-2.amazonaws.com"))).toEqual([
      "Dials names region ap-southeast-2, which nobody read",
    ]);
    expect(
      shapeIssues(row("Writes, declared", "s3://wardensec-state-000000000000-abcdefgh/wardensec/wardensec/*")),
    ).toEqual([]);
    // What a row genuinely read here still passes: this estate, its organization's other accounts, its zone's name
    // servers, and the vendors a release names in its own words.
    expect(shapeIssues(row("Accounts", `${CONSOLE} in ${REGION}; 222222222222; ${OLD_NAME_SERVERS[0]}`))).toEqual([]);
  });

  it("carries one nonce'd style block under a CSP that allows nothing else", async () => {
    const { html } = await page();
    const csp = pageHeaders(NONCE)["content-security-policy"];
    expect(csp).toMatch(/^default-src 'none'; style-src 'nonce-[^']+'; /);
    expect(csp).toContain("form-action 'none'");
    expect(html.match(/<style/g)).toHaveLength(1);
    expect(html).toContain(`<style nonce="${NONCE}">`);
    expect(() => pageHeaders("not a nonce!")).toThrow();
  });

  it("re-checks itself only while a row is waiting, at the shortest interval any waiting row asked for", async () => {
    const done = await page();
    expect(done.refresh).toBe(null);
    expect(done.html).not.toContain('http-equiv="refresh"');
    const waiting = await page({ dns: { [`${ZONE}|NS|8.8.8.8`]: answer(OLD_NAME_SERVERS) } });
    expect(waiting.results.find((r) => r.id === "R1")?.status).toBe("waiting");
    expect(waiting.refresh).toBe(15);
    expect(waiting.html).toContain('<meta http-equiv="refresh" content="15">');
    expect(waiting.html).toContain("checked again every 15 seconds");
  });

  // I13: R13 waits on tomorrow's 06:00 run, which is hours away. A page that reloads every fifteen seconds for all of
  // them is a tab burning a request a minute for a day; a page that never reloads misses the post.
  it("waits in minutes for a run that is hours away, and in seconds once it is close", async () => {
    const far = await page(NO_RUN_YET);
    expect(far.results.find((r) => r.id === "R13")?.status).toBe("waiting");
    expect(far.results.find((r) => r.id === "R13")?.retryAfterSec).toBe(300);
    expect(far.refresh).toBe(300);
    expect(far.html).toContain('<meta http-equiv="refresh" content="300">');
    expect(far.html).toContain("checked again every 5 min");

    // Five minutes before the run: back to the short interval, because the post can arrive at any moment.
    const close = await page({ ...NO_RUN_YET, now: new Date(Date.UTC(2026, 8, 13, 5, 55)) });
    expect(close.results.find((r) => r.id === "R13")?.retryAfterSec).toBe(15);
    expect(close.refresh).toBe(15);

    // One row waiting on the clock never holds back another that is waiting on something about to finish.
    const both = await page({ ...NO_RUN_YET, dns: { [`${ZONE}|NS|8.8.8.8`]: answer(OLD_NAME_SERVERS) } });
    expect(both.results.find((r) => r.id === "R1")?.status).toBe("waiting");
    expect(both.refresh).toBe(15);
  });

  // I8: on a first install there is no hub and no CI role, so the five rows an operator reads before either exists are
  // exactly the ones that must not render their fix as bare text. The repository comes from the edge stack instead.
  it("keeps every row's document link on a greenfield install, and withholds none", async () => {
    const green = await page(GREENFIELD);
    const linkOf = (results: readonly CheckResult[], id: RowId) => results.find((r) => r.id === id)?.fix?.link;
    // The install steps are linked on the website; the connect workflow is the operator's own repository's.
    for (const id of ["R4", "R5", "R7", "R8"] as const) {
      expect(linkOf(green.results, id), id).toMatch(/^https:\/\/wardensec\.ai\/docs\/install-checks#step-/);
    }
    expect(linkOf(green.results, "R11")).toMatch(/^https:\/\/github\.com\/example-org\/warden\//);
    expect(green.withheldLinks).toEqual([]);
    expect(green.html).toContain("https://wardensec.ai/docs/install-checks#step-6--the-operator-roles");
    expect(green.html).toContain("actions/workflows/connect-console.yml");
    for (const link of hrefs(green.html)) expect(linkAllowed(link, CONSOLE), link).toBe(true);

    // Without a repository the page does not invent one: three rows name their step with no link at all, R5 and R7 fall
    // back to the AWS page the step is about, and R11 tells the operator to find the workflow in their own repository.
    const blind = await page({ ...GREENFIELD, edge: { parameters: { RepositoryUrl: "" } } });
    for (const id of ["R4", "R8", "R11"] as const) expect(linkOf(blind.results, id), id).toBeUndefined();
    expect(linkOf(blind.results, "R5")).toMatch(/^https:\/\/eu-central-1\.console\.aws\.amazon\.com\/vpcconsole\//);
    expect(linkOf(blind.results, "R7")).toMatch(/^https:\/\/eu-central-1\.console\.aws\.amazon\.com\/cloudformation\//);
    expect(blind.results.find((r) => r.id === "R11")?.fix?.text).toContain("in your Warden repository");
    expect(blind.withheldLinks).toEqual([]);
  });

  it("says which rows come first when a row's real dependencies are not done", async () => {
    const { html } = await page(UNFINISHED);
    const deploy = html.slice(html.indexOf('id="deploy"'), html.indexOf('id="people"'));
    expect(deploy).toContain("Needs first: The hub; Cluster readiness.");
    expect(html.slice(html.indexOf('id="hub"'), html.indexOf('id="accounts"'))).not.toContain("Needs first");
  });

  // Finish (R14) is retired with the setup plane: past the limit the page runs no row at all.
  it("renders no row once setup has been open too long", async () => {
    const { html } = await page({}, { onlyFinish: true, openDays: 15 });
    expect([...html.matchAll(/<section /g)]).toHaveLength(0);
    expect(html).toContain("Warden setup · console.wardensec.example.com · account 111111111111 · 0 of 0 done");
    expect(html).not.toContain('id="finish"');
    // And it says the estate screen is missing because it was not read, not because there is nothing there.
    expect(html).toContain(escapeHtml(PAGE.noEstate(true)));
  });
});

// What stands on the page before anything is opened: closed folds cut to their summaries, then the markup removed.
function standing(html: string): string {
  let main = html.slice(html.indexOf("<body"));
  for (let before = ""; before !== main; ) {
    before = main;
    main = main.replace(
      /<details[^>]*>(<summary>(?:(?!<details)[\s\S])*?<\/summary>)(?:(?!<details)[\s\S])*?<\/details>/g,
      "$1",
    );
  }
  return unescapeHtml(main.replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
}

describe("what the setup page asks of a reader", () => {
  it("names steps by their titles: no row code is printed, folds included", async () => {
    for (const opts of [{}, UNFINISHED, GREENFIELD]) {
      const { html } = await page(opts);
      const text = unescapeHtml(html.slice(html.indexOf("<body")).replace(/<[^>]+>/g, " "));
      expect(text).not.toMatch(/\bR(?:[1-9]|1[0-4])\b/);
    }
  });

  it("stands under 600 words until something is opened", async () => {
    for (const opts of [{}, UNFINISHED, GREENFIELD]) {
      expect(standing((await page(opts)).html).split(" ").length).toBeLessThan(600);
    }
  });

  it("puts the next open step first and in full, a problem before anything else", async () => {
    const { html, results } = await page(UNFINISHED);
    const next = results.find((r) => r.status === "problem");
    if (next?.fix === undefined) throw new Error("the fixture has no problem to fix");
    const card = html.slice(html.indexOf('<div class="row next'), html.indexOf('<section class="row'));
    expect(html.indexOf('class="row ')).toBe(html.indexOf('class="row next'));
    expect(standing(`<body>${card}`)).toContain(ROWS[next.id].title);
    expect(card).toContain(escapeHtml(next.summary));
    expect(card).toContain('class="fix"');
    // Its line in the list points back up instead of printing the step twice.
    expect(html.split(escapeHtml(next.summary)).length).toBe(2);
    expect(standing(html)).toContain(`${results.filter((r) => SATISFIED.has(r.status)).length} of`);
  });

  it("folds a finished step to its title and state, and keeps its evidence inside", async () => {
    const { html, results } = await page(UNFINISHED);
    const finished = results.filter((r) => r.status === "done" && r.evidence.length > 0);
    expect(finished.length).toBeGreaterThan(0);
    const text = standing(html);
    for (const row of finished) {
      expect(text).toContain(ROWS[row.id].title);
      expect(text).not.toContain(row.summary);
      expect(html).toContain(escapeHtml(row.summary));
    }
  });

  it("leads to the console once every step is done, and from every message page", () => {
    const e = estate();
    const results: CheckResult[] = (["R1", "R3"] as const).map((id) => ({
      id,
      status: "done",
      summary: "Fine.",
      evidence: [],
      observedAt: NOW.toISOString(),
    }));
    const { html } = renderChecklist(
      { settings: e.deps.settings, viewerEmail: OPERATOR, results, onlyFinish: false, openDays: 1, estate: null },
      NONCE,
    );
    expect(standing(html)).toContain(PAGE.allDone);
    expect(hrefs(html)).toContain(`https://${CONSOLE}/`);
    expect(hrefs(messagePage({ nonce: NONCE, heading: PAGE.title, sentence: RESPONSES.notFound }))).toContain("/");
  });
});

// The estate screen follows the steps on /install. Its properties are different from a row's: it offers nothing
// to click, and it explains the one step in the install that asks the operator to leave the page.
describe("the estate screen on the setup page", () => {
  it("renders after the steps, so the next open step is what the operator reads first", async () => {
    const { html } = await page();
    const lead = html.indexOf(escapeHtml(ESTATE.heading));
    const firstRow = html.indexOf('class="row ');
    expect(lead).toBeGreaterThan(-1);
    expect(firstRow).toBeGreaterThan(-1);
    expect(firstRow).toBeLessThan(lead);
  });

  it("offers nothing to click: it prints the commands, and says Warden will not run them", async () => {
    const e = estate({ hub: { status: "ROLLBACK_COMPLETE" } });
    const view = await readEstate(e.ctx, e.deps.settings);
    const html = renderEstate(view);
    expect(html).not.toContain("href=");
    expect(FORBIDDEN_ELEMENTS.test(html)).toBe(false);
    expect(html).toContain(escapeHtml("aws cloudformation delete-stack --stack-name wardensec-hub"));
    expect(html).toContain(escapeHtml(ESTATE.residueWardenWillNot));
  });

  // Every row's text goes through withholdSecrets and clip before it can render (checks/index.ts). This screen renders
  // estate-controlled strings too — a cluster name, an analyzer's name, an AWS error code — and must not be the way
  // around that filter, or the way an unbounded name inflates a 10-second Lambda's response.
  it("withholds a secret-shaped estate string and bounds a long one, exactly as a row's text is", async () => {
    const token = `xoxb-${"9".repeat(40)}`;
    const long = "L".repeat(LIMITS.copy + 500);
    const e = estate({
      routes: {
        "eks:ListClusters": () => ({ clusters: [CLUSTER, token] }),
        "accessanalyzer:ListAnalyzers": () => ({
          analyzers: [{ name: long, type: "ACCOUNT_UNUSED_ACCESS", status: "ACTIVE" }],
        }),
      },
    });
    const html = renderEstate(await readEstate(e.ctx, e.deps.settings));
    expect(SECRET_SHAPED.test(unescapeHtml(html))).toBe(false);
    expect(html).toContain(escapeHtml(CHECK.withheld));
    expect(html).not.toContain("L".repeat(LIMITS.copy + 1));
    expect(html).toContain("…");
  });

  it("shows the measured lines with their arithmetic, and the total's own honesty note", async () => {
    const { html } = await page();
    // 418 principals at $0.20, the line the repository budgets nothing for.
    expect(html).toContain(escapeHtml("$0.20 per IAM role or user, per month × 418"));
    expect(html).toContain(escapeHtml(ESTATE.costMeasured));
    expect(html).toContain("AWS list prices, us-east-1, schedule generated");
    expect(html).toContain(escapeHtml(ESTATE.costPlan));
    expect(html).toContain(escapeHtml(ESTATE.costNoFigure));
    expect(html).toContain(escapeHtml(ESTATE.costOmitted(2)));
  });

  it("names every cluster in its region, and the checks that do not run where there is no reader inside", async () => {
    const { html } = await page();
    expect(html).toContain(escapeHtml(CLUSTER));
    expect(html).toContain(escapeHtml(WATCHED_CLUSTER));
    expect(html).toContain(escapeHtml(ESTATE.clusterHome));
    expect(html).toContain(escapeHtml(ESTATE.clusterWatched));
    expect(html).toContain(escapeHtml(CHECKS_NEEDING_AN_INSIDE_READER[0]));
    // And the boundary of what it looked at, which is what stops this screen reading as the whole estate.
    expect(html).toContain(escapeHtml(ESTATE.clustersCoverage([REGION], ACCOUNT)));
    expect(html).toContain(escapeHtml(ESTATE.clustersOtherAccounts(1)));
  });

  // The Secrets Manager step is the one moment the install sends the operator somewhere else, and it is kept. The
  // page therefore carries the whole argument: what that step trusts, which shorter routes were refused and why, and
  // what to do when the code is lost.
  it("says what the first sign-in trusts, which shorter routes were refused, and the way back", async () => {
    const { html } = await page();
    expect(html).toContain(escapeHtml(ESTATE.signInHeading));
    expect(html).toContain(escapeHtml(ESTATE.signInTrusts));
    for (const refusal of [ESTATE.signInRefusedOutput, ESTATE.signInRefusedEmail, ESTATE.signInRefusedParameter]) {
      expect(html).toContain(escapeHtml(refusal));
    }
    expect(html).toContain(escapeHtml(ESTATE.signInWatched("wardensec-edge")));
    expect(html).toContain(escapeHtml(ESTATE.signInFallback("wardensec-edge")));
  });

  // Zero authorities known not to be yours is two states, and the count must not print the second sentence for both:
  // "Warden could not establish that any of them is yours" would be what an estate whose every authority is yours reads.
  it("tells an estate where every authority is yours apart from one where none could be established", async () => {
    const e = estate();
    const view = await readEstate(e.ctx, e.deps.settings);
    const total = view.authority.length;

    const allMine = renderEstate({ ...view, authority: view.authority.map((a) => ({ ...a, yours: true })) });
    expect(unescapeHtml(allMine)).toContain(`${total} approvals needed. All of them are yours.`);
    expect(unescapeHtml(allMine)).not.toContain("cannot tell");

    const oneObserved = renderEstate({
      ...view,
      authority: view.authority.map((a, i) => ({ ...a, yours: i === 0 ? true : null })),
    });
    expect(unescapeHtml(oneObserved)).toContain(
      `${total} approvals needed. Warden cannot tell from here who gives ${total - 1} of them.`,
    );

    const someoneElse = renderEstate({
      ...view,
      authority: view.authority.map((a, i) => ({ ...a, yours: i === 0 ? false : null })),
    });
    expect(unescapeHtml(someoneElse)).toContain(`${total} approvals needed. At least 1 is from someone else.`);
  });

  it("escapes a hostile cluster name, bucket name and error code", async () => {
    const nasty = '<img src=x onerror=alert(1)>&"';
    const { html } = await page({
      routes: {
        "eks:ListClusters": () => ({ clusters: [nasty] }),
        "cloudtrail:DescribeTrails": () => ({
          trailList: [{ Name: nasty, TrailARN: "arn:aws:cloudtrail:x", S3BucketName: nasty, IsMultiRegionTrail: true }],
        }),
      },
    });
    expect(html).not.toContain(nasty);
    expect(html).toContain(escapeHtml(nasty));
  });

  it("says the screen is missing rather than showing an empty estate when the assembly fails", async () => {
    const e = estate();
    const results = await runChecklist(e.deps, e.ctx, { onlyFinish: false, openDays: 1 });
    const rendered = renderChecklist(
      { settings: e.deps.settings, viewerEmail: OPERATOR, results, onlyFinish: false, openDays: 1, estate: null },
      NONCE,
    );
    expect(rendered.html).toContain(escapeHtml(PAGE.noEstate(false)));
    expect(rendered.html).not.toContain('id="estate-clusters"');
    expect(rendered.html).not.toContain('id="estate-cost"');
  });
});
