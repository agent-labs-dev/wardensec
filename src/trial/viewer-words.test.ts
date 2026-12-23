import { readdirSync, readFileSync } from "node:fs";
import ts from "typescript";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { fixture, manifest, release } from "./__fixtures__/snapshot.js";
import { publishTrialSnapshot, readTrialSnapshot } from "./files.js";
import { coveragePage, launchPage, viewerRefusalPage } from "./viewer-page.js";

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
    launch: launchPage("fixture-nonce"),
    refusal: viewerRefusalPage("fixture-nonce"),
    coverage: coveragePage("fixture-nonce", snapshot),
  };
  expect(pages.coverage).toContain("<code>warden try --clear</code>");
  // The page says what the look covers under its heading, and what it leaves out before any result.
  const order = [
    "</header>",
    "<p>This report covers TLS and post-quantum settings on load balancers and CloudFront in this account and Region. Warden made no AWS writes.</p>",
    '<section aria-label="What needs attention">',
    "<h2>Outside this snapshot</h2>",
    "<h2>What Warden saw</h2>",
    "<h2>Local snapshot</h2>",
    "<h2>Coverage</h2>",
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
  expect(html).toContain(">CloudFront Distributions</th>");
  expect(html).toContain(">Application &amp; Network Load Balancers (ELBv2)</th>");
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
