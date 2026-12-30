import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { LISTENER_POLICIES } from "../verifier/actions/table.js";
import { deniedFixture, emptyFixture, fixture, manifest, release } from "./__fixtures__/snapshot.js";
import { type OpenSnapshot, publishTrialSnapshot, readTrialSnapshot } from "./files.js";
import { recoveryLines, verdictLine } from "./host-entry.js";
import { deniedPermissions, TRY_READ_ACTIONS } from "./operations.js";
import { coveragePage, launchPage, viewerRefusalPage } from "./viewer-page.js";
import { readWorkerReport } from "./worker-schema.js";

const forbidden = [
  /\bnothing leaves\b/i,
  /\bno (?:data|traffic|information) leaves\b/i,
  /\b(?:no|zero) (?:network|outbound) (?:traffic|requests)\b/i,
  /\b(?:ready|results?|look|findings?|snapshot)\b[^.]{0,35}\b(?:in|within|under)\s+(?:\d+|one|two|three|four|five|ten)\s*(?:sec|min|hour)/i,
  /\b(?:shipped|shipping|unshipped|generally available|now available)\b/i,
];

function matches(input: string): string[] {
  const source = ts.createSourceFile("viewer.ts", input, ts.ScriptTarget.Latest, true);
  const violations: string[] = [];
  function visit(node: ts.Node) {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      const text = node.text
        .replace(/<[^>]*>/g, " ")
        .replace(/\s+/g, " ")
        .trim();
      if (forbidden.some((rule) => rule.test(text))) violations.push(text);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return violations;
}

it("holds every authored viewer string to the local snapshot claims", () => {
  const root = new URL("./", import.meta.url);
  const files = readdirSync(root).filter(
    (name) => /^(?:serve|viewer-.+)\.ts$/.test(name) && !name.endsWith(".test.ts"),
  );
  expect(files).toContain("viewer-page.ts");
  const violations = files.flatMap((file) =>
    matches(readFileSync(new URL(file, root), "utf8")).map((line) => `${file}: ${line}`),
  );
  expect(violations).toEqual([]);
});

it.each([
  "<p>Nothing leaves this machine.</p>",
  "<p>No data leaves this machine.</p>",
  "<p>Zero outbound requests.</p>",
  "<p>Results in five minutes.</p>",
  "<p>Your snapshot is ready in 30 seconds.</p>",
  "<p>This feature has shipped.</p>",
  "<p>This feature has not shipped.</p>",
])("flags an unsupported claim in %s", (bad) => {
  expect(matches(`const page = ${JSON.stringify(bad)}`)).toHaveLength(1);
});

// What a person reads: the page text with markup, styles and scripts removed, so a claim split across string
// concatenation or an interpolation boundary is read joined.
function rendered(html: string): string[] {
  const text = html
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(
      /&(amp|lt|gt|quot|#39);/g,
      (_all, name: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'" })[name] ?? " ",
    )
    .replace(/\s+/g, " ")
    .trim();
  return forbidden.filter((rule) => rule.test(text)).map((rule) => `${rule.source}: ${text}`);
}

it("holds every rendered viewer page to the local snapshot claims", async () => {
  const directory = makeTempDir("trial-viewer-words-");
  const { report, evidence } = fixture();
  await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain: true });
  const snapshot = await readTrialSnapshot(directory, release, manifest);
  if (snapshot === null) throw new Error("the fixture snapshot did not read back");
  const pages = {
    launch: launchPage("fixture-nonce", false),
    refusal: viewerRefusalPage("fixture-nonce", false),
    "kept launch": launchPage("fixture-nonce", true),
    "kept refusal": viewerRefusalPage("fixture-nonce", true),
    coverage: coveragePage("fixture-nonce", snapshot),
  };
  expect(pages.coverage).toContain("<code>warden try --clear</code>");
  // The answer first, then what the look covers and leaves out, before any result.
  const order = [
    "</header>",
    '<p class="verdict',
    '<section aria-label="What needs attention">',
    '<p class="limits">Covers only TLS on load balancers in this Region and on CloudFront across the whole account. Nothing else was read, and Warden made no AWS writes. This checks settings, not live connections.</p>',
    "<h2>What Warden saw</h2>",
    "<summary>How this was read</summary>",
    '<footer class="foot">',
  ].map((part) => pages.coverage.indexOf(part));
  expect(order.every((at) => at >= 0)).toBe(true);
  expect(order).toEqual([...order].sort((a, b) => a - b));
  expect(Object.entries(pages).flatMap(([name, html]) => rendered(html).map((line) => `${name}: ${line}`))).toEqual([]);
});

it("names each admitted read and reserves the raw operation ID for its tooltip", async () => {
  const directory = makeTempDir("trial-labels-");
  const { report, evidence } = fixture();
  await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence);
  const snapshot = await readTrialSnapshot(directory, release, manifest);
  if (snapshot === null) throw new Error("the fixture snapshot did not read back");
  const receipt = snapshot.report.receipts[0];
  if (!receipt) throw new Error("the fixture has no receipts");
  const receipts = manifest.operations.map(({ id }) => ({ ...receipt, operation: id }));
  const html = coveragePage("test", { ...snapshot, report: { ...snapshot.report, receipts, checks: [] } });
  const labels = [...html.matchAll(/<th scope="row" title="([^"]+)">([^<]+)<\/th>/g)];
  expect(labels.map((match) => match[1])).toEqual(receipts.map((row) => row.operation));
  expect(new Set(labels.map((match) => match[2])).size).toBe(receipts.length);
  expect(html).toContain(">CloudFront distributions</th>");
  expect(html).toContain(">Application and Network Load Balancers</th>");
  expect(html).not.toContain("Inventory check");
  expect(html.replace(/<[^>]*>/g, "")).not.toMatch(/\b(?:pq|sts)\./);
  expect(html).not.toContain("not applicable to this account");
});

it.each([
  ['"<p>Nothing " + "leaves this machine.</p>"', "<p>Nothing " + "leaves this machine.</p>"],
  ["an interpolated claim", `<p>Your snapshot is ready ${"in"} 30 seconds.</p>`],
  ["a claim across elements", "<p>No data</p><p>leaves this machine.</p>"],
])("flags a claim the source scan reads in pieces once it is rendered: %s", (_name, html) => {
  expect(rendered(html)).toHaveLength(1);
});

const listener = (over: Record<string, unknown>) => ({
  subject: "example.test",
  port: 443,
  protocol: "HTTPS",
  detailKind: "review",
  attention: "review",
  ...over,
});
async function coverage(checks: unknown[]): Promise<string> {
  const directory = makeTempDir("trial-listeners-");
  const { report, evidence } = fixture();
  await publishTrialSnapshot(directory, Buffer.from(JSON.stringify({ ...report, checks })), evidence);
  const snapshot = await readTrialSnapshot(directory, release, manifest);
  if (snapshot === null) throw new Error("the fixture snapshot did not read back");
  return coveragePage("test", snapshot);
}
const listeners = (...items: unknown[]) => [{ id: "pq.elbv2.listeners", status: "complete", fact: "Read.", items }];
const words = (html: string) =>
  html
    .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ");

it("opens with one sentence that says what needs attention", async () => {
  const verdictOf = (html: string) => /<p class="verdict[^>]*>([^<]+)<\/p>/.exec(html)?.[1];
  expect(verdictOf(await coverage(listeners(listener({}))))).toBe("1 listener needs attention");
  expect(verdictOf(await coverage(listeners(listener({}), listener({ subject: "b.example.test" }))))).toBe(
    "2 listeners need attention",
  );
  const calm = listener({ detailKind: "hybrid", attention: "info" });
  expect(verdictOf(await coverage(listeners(calm)))).toBe("Nothing needs attention in the resources read");
});

// A look with no finding, as the scanner leaves it: `empty` is an account or Region with nothing in it.
type Report = OpenSnapshot["report"];
async function quietLook(over: Partial<Record<keyof Report, unknown>>, retained = false) {
  const directory = makeTempDir("trial-quiet-");
  const { report, evidence } = emptyFixture();
  await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence);
  const snapshot = await readTrialSnapshot(directory, release, manifest);
  if (snapshot === null) throw new Error("the fixture snapshot did not read back");
  const look = { ...snapshot.report, ...over } as Report;
  const page = coveragePage("test", { ...snapshot, report: look, retained });
  return {
    page: words(page),
    asked: [...page.matchAll(/<li><code>([^/]+)<\/code><\/li>/g)].map(([, name = ""]) => name.replace("<wbr>", "")),
    button: words(/<button[^>]*>.*?<\/button>/.exec(page)?.[0] ?? "").trim(),
    metric: /Needs attention<strong[^>]*>([^<]+)</.exec(page)?.[1],
    line: verdictLine(look),
    fix: recoveryLines(look, retained),
  };
}
const roots = ["pq.elbv2.load-balancers", "pq.classic.load-balancers", "pq.cloudfront.distributions"];
const read = roots.map((id) => ({ id, status: "complete", fact: "0 seen.", items: [] }));
const some = "Some reads did not finish, and Warden found nothing it can assess in the others.";
const uncovered =
  "1 load balancer has no listener this look covers. It covers HTTP, HTTPS and TLS on Application and Network Load Balancers, and HTTPS and SSL on Classic Load Balancers.";
// The scanner writes one row for each check.
const withRow = (row: { id: string } & Record<string, unknown>) => [...read.filter(({ id }) => id !== row.id), row];
const seen = (id: string) => withRow({ id, status: "complete", fact: "1 seen.", counts: { listed: 1 }, items: [] });
const undecided = (id: string, detailKind: string) =>
  withRow({ id, status: "complete", fact: "1 seen.", items: [listener({ detailKind, attention: "info" })] });

it.each([
  ["an empty account or a wrong Region", {}, "warden try", " and no CloudFront distribution in this account"],
  [
    "the post-quantum command",
    { command: "post-quantum" },
    "warden post-quantum --local",
    " and no CloudFront distribution in this account",
  ],
  [
    "a partition without CloudFront",
    { checks: [...read.slice(0, 2), { id: roots[2], status: "out-of-scope", reason: "Not offered." }] },
    "warden try",
    "",
  ],
] as const)(
  "says there was nothing to check on the page and in the terminal: %s",
  async (_name, over, command, edge) => {
    const { page, line } = await quietLook(over);
    const headline = "Nothing to check in this account and Region";
    const detail = `Warden found no load balancer in this Region${edge}. Try the Region your sites run in:`;
    expect(page).toContain(`${headline} ${detail} ${command} --region &lt;region&gt;`);
    expect(line).toBe(`${headline}. ${detail} ${command} --region <region>`);
    for (const text of [page, line]) expect(text).not.toMatch(/Nothing needs attention|No result yet/);
    expect(page.includes("on CloudFront across the whole account")).toBe(edge !== "");
  },
);

it.each([
  ["a gap", { checks: [...read, { id: "pq.elbv2.listeners", status: "gap", reason: "denied" }] }, some],
  ["an early stop", { checks: read.map((row) => ({ ...row, status: "partial", gap: "throttled" })) }, some],
  ["no inventory read", { receipts: [] }, "No load balancer or CloudFront read finished."],
])("says there is no result yet on the page and in the terminal: %s", async (_name, over, detail) => {
  const { page, metric, line } = await quietLook(over);
  expect(page).toContain(`No result yet ${detail}`);
  expect(line).toContain(`No result yet. ${detail}`);
  expect(metric).toBe("Unknown");
  for (const text of [page, line]) expect(text).not.toMatch(/Nothing needs attention|Nothing to check/);
});

it.each([
  ["a Classic Load Balancer with only HTTP", seen("pq.classic.load-balancers"), uncovered],
  ["a Network Load Balancer with only TCP", seen("pq.elbv2.load-balancers"), uncovered],
  ["a Classic listener", undecided("pq.classic.load-balancers", "classic"), "1 listener could not be judged."],
  ["an unknown policy", undecided("pq.elbv2.listeners", "unknown"), "1 listener could not be judged."],
  [
    "a distribution without a policy",
    undecided("pq.cloudfront.distribution", "viewerUnknown"),
    "1 CloudFront distribution could not be judged.",
  ],
])(
  "reports neither a clean nor an empty account for what it saw but could not assess: %s",
  async (_name, checks, detail) => {
    const { page, metric, line } = await quietLook({ checks });
    const headline = "Warden could not assess what it found here";
    expect(page).toContain(`${headline} ${detail}`);
    expect(line).toBe(`${headline}. ${detail}`);
    expect(metric).toBe("Unknown");
    for (const text of [page, line]) expect(text).not.toMatch(/Nothing needs attention|Nothing to check|--region/);
  },
);

it("names load balancers it could not cover beside ones it judged, on the page and in the terminal", async () => {
  const judged = listeners(listener({ detailKind: "hybrid", attention: "ok" }));
  const elbv2 = {
    id: "pq.elbv2.load-balancers",
    status: "complete",
    fact: "1 seen.",
    counts: { listed: 1 },
    items: [],
  };
  const classic = { ...elbv2, id: "pq.classic.load-balancers" };
  const headline = "Nothing needs attention in the resources read";
  const mixed = await quietLook({ checks: [elbv2, ...judged, classic] });
  expect(mixed.page).toContain(`${headline} ${uncovered}`);
  expect(mixed.line).toBe(`${headline}. ${uncovered}`);
  expect((await quietLook({ checks: [elbv2, ...judged] })).line).toBe(`${headline}.`);
  // A denied listener read says nothing about which listeners a load balancer has.
  const denied = { id: "pq.elbv2.listeners", status: "gap", reason: "denied" };
  expect((await quietLook({ checks: [elbv2, denied] })).line).not.toContain("this look covers");
});

// The names in AWS's service authorization reference, written out so a renamed read cannot rename them unseen.
const elbActions = [
  "elasticloadbalancing:DescribeLoadBalancers",
  "elasticloadbalancing:DescribeListeners",
  "elasticloadbalancing:DescribeTags",
  "elasticloadbalancing:DescribeSSLPolicies",
  "elasticloadbalancing:DescribeListenerCertificates",
  "elasticloadbalancing:DescribeLoadBalancerPolicies",
];
const edgeActions = [
  "cloudfront:ListDistributions",
  "cloudfront:ListDistributionTenants",
  "cloudfront:ListConnectionGroups",
  "cloudfront:GetDistribution",
  "cloudfront:GetOriginAccessControl",
  "cloudfront:GetVpcOrigin",
];
const finish = "Finish this report before you run it again.";
const failed = (reason: string) => roots.map((id) => ({ id, status: "gap", reason }));

it("names every permission of a service that denied a read, and no sign-in read", () => {
  expect(deniedPermissions(["pq.classic.policies"])).toEqual(elbActions);
  expect(deniedPermissions(["pq.cloudfront.groups"])).toEqual(edgeActions);
  expect(deniedPermissions(["pq.cloudfront.groups", "pq.elbv2.listeners"])).toEqual([...elbActions, ...edgeActions]);
  expect(deniedPermissions(["sts.identity", "not a read"])).toEqual([]);
});

it.each([
  ["a denied listing", [read[0], read[1], { id: roots[2], status: "gap", reason: "denied" }], edgeActions],
  [
    "one denied item among finished ones",
    withRow({
      id: "pq.elbv2.listeners",
      status: "partial",
      fact: "1 successful read.",
      gap: "throttled, denied",
      items: [],
    }),
    elbActions,
  ],
] as const)(
  "asks for the denied service's permissions and stays a partial look: %s",
  async (_name, checks, actions) => {
    const { page, asked, button, fix } = await quietLook({ checks });
    expect(asked).toEqual(actions);
    expect(fix).toEqual([
      "AWS denied some reads. Ask your AWS admin to allow these read-only actions, then run warden try again:",
      ...actions.map((name) => `  ${name}`),
      finish,
    ]);
    expect(page).toContain("Partial coverage.");
    expect(page).not.toMatch(/Nothing was read|Meant another/);
    expect(button).toBe("Finish &amp; show warden setup");
  },
);

it.each([
  ["try", "denied", "warden try", [...elbActions, ...edgeActions]],
  ["try", "expired", "warden try", []],
  ["post-quantum", "timeout", "warden post-quantum --local", []],
] as const)("says nothing was read, with the way back, on %s: %s", async (command, reason, again, actions) => {
  const { page, asked, button, metric, line, fix } = await quietLook({
    command,
    checks: failed(reason),
    receipts: [],
  });
  const elsewhere = `${again.replace("warden", "warden --profile=<name>")} --region <region>`;
  expect(page).toContain("Nothing was read. This is not a clean result.");
  expect(page).toContain(`${again} again`);
  expect(page).toContain(elsewhere.replaceAll("<", "&lt;").replaceAll(">", "&gt;"));
  expect(page).not.toMatch(/Partial coverage|warden setup|Nothing needs attention/);
  expect(button).toBe("Finish");
  expect(metric).toBe("Unknown");
  expect(asked).toEqual(actions);
  expect(line).toBe("No result yet. No load balancer or CloudFront read finished. The report lists each read.");
  expect(fix).toEqual([
    actions.length
      ? `AWS denied access. Ask your AWS admin to allow these read-only actions, then run ${again} again:`
      : reason === "expired"
        ? `AWS rejected this sign-in. Sign in again and check this machine's clock, then run ${again} again.`
        : `Check your AWS sign-in and this machine's network access to AWS, then run ${again} again.`,
    ...actions.map((name) => `  ${name}`),
    "Meant another sign-in or Region? Run:",
    `  ${elsewhere}`,
    finish,
  ]);
});

it("asks for a new sign-in, and for no permission, when AWS rejects the session midway", async () => {
  const { page, asked, fix } = await quietLook({ checks: [read[0], ...failed("expired").slice(1)] });
  expect(asked).toEqual([]);
  expect(fix).toEqual([
    "AWS rejected this sign-in. Sign in again and check this machine's clock, then run warden try again.",
    finish,
  ]);
  expect(page).toContain("Partial coverage.");
  expect(page).toContain("Sign-in rejected");
  expect(page).not.toMatch(/AWS denied|read-only actions|elasticloadbalancing:|cloudfront:/);
});

it("asks for a new sign-in and the denied service's permissions when AWS denied one read and then the session", async () => {
  const { report, evidence } = deniedFixture(true);
  const validated = readWorkerReport(Buffer.from(JSON.stringify(report)), evidence);
  const { page, asked, fix } = await quietLook(validated);
  const renew =
    "AWS denied some reads and rejected this sign-in for others. Sign in again and check this machine's clock.";
  const ask = "Ask your AWS admin to allow these read-only actions, then run warden try again:";
  expect(asked).toEqual(elbActions);
  expect(page).toContain(`${renew} ${ask}`);
  expect(fix.slice(0, elbActions.length + 1)).toEqual([`${renew} ${ask}`, ...elbActions.map((name) => `  ${name}`)]);

  // The same two causes in a look that did read something.
  const partial = await quietLook({
    checks: [read[0], { id: roots[1], status: "gap", reason: "denied" }, ...failed("expired").slice(2)],
  });
  expect(partial.page).toContain("Partial coverage.");
  expect(partial.asked).toEqual(elbActions);
  expect(partial.fix[0]).toBe(`${renew} ${ask}`);
});

it.each([
  ["reads AWS denied", { checks: failed("denied"), receipts: [] }],
  ["a rejected sign-in", { checks: failed("expired"), receipts: [] }],
  ["an account with nothing in it", {}],
])("says what blocks the next look wherever it names a command to run again: %s", async (_name, over) => {
  const kept =
    "Before you run it again, finish this report, then run warden try --clear. The saved report blocks a new look until you clear it or it expires.";
  for (const [retained, said, other] of [
    [true, kept, finish],
    [false, finish, kept],
  ] as const) {
    const { page, fix } = await quietLook(over, retained);
    // The command is set as code on the page, so the reader's text has a space after it.
    expect(page).toContain(said.replace("--clear.", "--clear ."));
    expect(page).not.toContain(other);
    expect(fix.at(-1)).toBe(said);
  }
});

it("offers no fix where nothing failed", async () => {
  const { page, fix } = await quietLook({
    checks: withRow({ ...listeners(listener({ detailKind: "hybrid", attention: "ok" }))[0], id: "pq.elbv2.listeners" }),
  });
  expect(fix).toEqual([]);
  expect(page).not.toMatch(/AWS denied|Nothing was read|Partial coverage/);
});

it("does not name CloudFront among unfinished reads where AWS does not offer it", async () => {
  const checks = [
    ...roots.slice(0, 2).map((id) => ({ id, status: "gap", reason: "denied" })),
    { id: roots[2], status: "out-of-scope", reason: "Not offered." },
  ];
  const { page, line } = await quietLook({ checks, receipts: [] });
  expect(page).toContain("No result yet No load balancer read finished.");
  expect(line).toBe("No result yet. No load balancer read finished. The report lists each read.");
});

it("gives the page the same count of what could not be judged as the terminal", async () => {
  const items = [
    listener({ detailKind: "hybrid", attention: "ok" }),
    listener({ detailKind: "unknown", attention: "info" }),
  ];
  const { page, line } = await quietLook({ checks: listeners(...items) });
  const headline = "Nothing needs attention in the resources read";
  expect(page).toContain(`${headline} 1 listener could not be judged.`);
  expect(line).toBe(`${headline}. 1 listener could not be judged.`);
});

it("lists every AWS read the scan can make, without CloudFront where AWS does not offer it", async () => {
  const listed = (html: string) =>
    /The scan can make only these AWS reads: ([A-Za-z, ]+)\./.exec(words(html))?.[1]?.split(", ");
  const reads = TRY_READ_ACTIONS.filter(({ phase }) => phase !== "mfa");
  expect(listed(await coverage(listeners(listener({}))))).toEqual([...new Set(reads.map(({ action }) => action))]);
  const outside = { id: "pq.cloudfront.distributions", status: "out-of-scope", reason: "Not offered." };
  const regional = reads.filter(({ id }) => !id.startsWith("pq.cloudfront."));
  expect(listed(await coverage([...listeners(listener({})), outside]))).toEqual([
    ...new Set(regional.map(({ action }) => action)),
  ]);
});

it("says a correct redirect is one, and that any other HTTP listener was not confirmed", async () => {
  const http = { port: 80, protocol: "HTTP", detailKind: "plainListener" };
  const good = words(await coverage(listeners(listener({ ...http, attention: "ok" }))));
  expect(good).toContain("Redirects HTTP to HTTPS by default. Other listener rules were not checked.");
  expect(good).toContain("Nothing needs attention in the resources read");
  expect(good).not.toContain("No redirect to HTTPS was confirmed");
  // The report cannot tell a missing redirect from an unread one, so it says neither as a fact.
  const open = words(await coverage(listeners(listener(http))));
  expect(open).toContain("Accepts HTTP. No redirect to HTTPS was confirmed.");
  expect(open).not.toContain("Redirects HTTP to HTTPS");
});

it("names a load balancer and keeps its full identifier in a fold", async () => {
  const id = "0123456789abcdef";
  const arn = `arn:aws:elasticloadbalancing:us-east-1:000000000001:loadbalancer/net/edge-tcp/${id}`;
  const results = async (subject: string) =>
    (await coverage(listeners(listener({ subject, protocol: "TLS" })))).split("<h2>What Warden saw</h2>")[1] ?? "";
  const html = await results(arn);
  const row = html.slice(html.indexOf("<li>"), html.indexOf("</li>"));
  expect(words(row.slice(0, row.indexOf("<details>")))).toContain("edge-tcp");
  expect(row.slice(0, row.indexOf("<details>"))).not.toContain(arn);
  expect(row.slice(row.indexOf("<details>"))).toContain(`<summary>Full ARN</summary>`);
  expect(row.slice(row.indexOf("<details>"))).toContain(arn);
  // An identifier of any other shape is shown whole, never cut to a part of itself.
  const odd = `${arn}/extra/parts`;
  const whole = await results(odd);
  expect(whole.slice(whole.indexOf("<li>"), whole.indexOf("</li>"))).not.toContain("<details>");
  expect(whole).toContain(odd);
});

it.each(["ELBSecurityPolicy-TLS13-1-2-2021-06", "TLSv1.2_2021", "TLSv1.3_2025", "SSLv3"])(
  "prints AWS's policy name %s as AWS writes it",
  async (policy) => {
    const html = await coverage(listeners(listener({ subject: "public-web", policy })));
    expect(html).toContain(`<code class="estate-name" translate="no">${policy}</code>`);
    expect(html).not.toContain("[.]");
  },
);

it.each([
  ["TLSv1.2_2021.example.test", "TLSv1.2_2021.example.test"],
  ["https://example.test/TLSv1.2_2021", "https://example.test/"],
  ["TLSv1.2_2021\n", "TLSv1.2_2021\n"],
  ["<b>TLSv1.2_2021</b>", "<b>TLSv1.2_2021</b>"],
  ["ELBSecurityPolicy-example.test", "ELBSecurityPolicy-example.test"],
])("still defuses a policy value that only resembles one: %j", async (policy, raw) => {
  const directory = makeTempDir("trial-hostile-");
  const { report, evidence } = fixture();
  await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence);
  const snapshot = await readTrialSnapshot(directory, release, manifest);
  if (snapshot === null) throw new Error("the fixture snapshot did not read back");
  const checks = listeners(listener({ policy })) as unknown as typeof snapshot.report.checks;
  const html = coveragePage("test", { ...snapshot, report: { ...snapshot.report, checks } });
  expect(html).not.toContain(raw);
});

it("recommends a policy Defend itself accepts, for the kind of listener it is", async () => {
  for (const [protocol, kind] of [
    ["HTTPS", "application"],
    ["TLS", "network"],
  ] as const) {
    const html = await coverage(listeners(listener({ protocol })));
    const named = /Recommended policy: <code class="estate-name">([^<]+)<\/code>/.exec(html)?.[1];
    expect(LISTENER_POLICIES[kind]).toContain(named);
  }
  expect(await coverage(listeners(listener({ detailKind: "hybrid", attention: "info" })))).not.toContain(
    "Recommended policy",
  );
});

it("says once that a link expired, with the command to copy", () => {
  for (const html of [launchPage("test", false), viewerRefusalPage("test", false)]) {
    expect(words(html).split("This link has expired. Run warden try again.").length).toBe(2);
    expect(html).toMatch(/<button[^>]*>Copy <code>warden try<\/code><\/button>/);
    expect(words(html)).toContain(finish);
    expect(words(html)).not.toContain("--clear");
  }
  // A kept report blocks the next look after its viewer is gone too.
  for (const html of [launchPage("test", true), viewerRefusalPage("test", true)]) {
    const said = words(html);
    expect(said).toContain("Before you run it again, finish this report, then run warden try --clear .");
    expect(said).not.toContain(finish);
    expect(said.indexOf("--clear")).toBeLessThan(said.indexOf("Copy warden try"));
  }
});
