import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { buildRunbooks, ROOT } from "../../tools/build-runbooks.js";
import { dashboardInput, dashFid } from "../render/__fixtures__/dashboard.js";
import { escHtml } from "../render/escape.js";
import { captureDiagnostics, samplePathForTemplate } from "./__fixtures__/route-sample.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, NOW, VIEWER } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import {
  displayReadFailureShown,
  noteDisplayReadFailure,
  showDisplayReadFailures,
  takeDisplayReadFailure,
  withDisplayReads,
} from "./display-reads.js";
import { shell } from "./html.js";
import { html } from "./http.js";
import { sentenceText } from "./model/cases.js";
import { captureRead, readCauseOf, readFailedBadge, readFailureSentence } from "./model/read-model.js";
import { run as foldLedger, K1, twoKeepers } from "./pages/__fixtures__/authority.js";
import { ROUTES } from "./routes/index.js";
import { findingRecheckFormId } from "./routes/read.js";
import { handleConsoleRequest } from "./server.js";
import type { Route } from "./types.js";
import { CASE_ALERT_WORDS } from "./words/case-notices.js";
import { OBSERVED_ACTS, OBSERVED_WORDS } from "./words/install.js";
import { destinations, type ReadDestination, recovery } from "./words/read-failures.js";
import { NOT_READ_LABEL, STATUS_WORDS } from "./words/status.js";
import { STATE_LINES, VERDICT_GAPS, VERDICT_STRIP_LABELS } from "./words/verdict.js";

describe("display-reads banner coverage (M3) and per-id failure tracking (L3)", () => {
  it.each(["f", "findings"])(
    "reports an unreadable board on /%s finding details, exports and rechecks",
    async (prefix) => {
      const h = await consoleHarness();
      const id = dashFid(1).slice(2);
      const path = `/${prefix}/${id}`;
      const recheck = `${path}/recheck`;
      const form = findingRecheckFormId(id);
      h.deps.store.dashboard = () => Promise.reject(new Error("dashboard unavailable"));
      const detail = await h.get(ALICE, path);
      const posted = await h.post(ALICE, recheck, {}, form);
      for (const res of [detail, posted]) {
        expect(res.status).toBe(503);
        expect(res.body).toContain("Scan results read failed.");
        expect(res.body).not.toContain("No board yet");
        expect(res.body).not.toContain("dashboard unavailable");
      }
      const download = await h.get(ALICE, `${path}?format=json`);
      expect(download.status).toBe(503);
      expect(download.headers["content-type"]).toContain("application/json");
      expect(JSON.parse(download.body)).toEqual({ error: readFailureSentence("store.dashboard", "unavailable") });
      expect((await h.post(ALICE, recheck, {})).status).toBe(400);
      expect((await h.post(VIEWER, recheck, {}, form)).status).toBe(403);
    },
  );

  it("keeps a confirmed absent board distinct from a failed read", async () => {
    const h = await consoleHarness();
    h.deps.store.dashboard = () => Promise.resolve(null);
    const path = `/${dashFid(1)}`;
    const detail = await h.get(ALICE, path);
    expect(detail.status).toBe(404);
    expect(detail.body).toContain("No board yet");
    const download = await h.get(ALICE, `${path}?format=json`);
    expect(download.status).toBe(404);
    expect(JSON.parse(download.body)).toEqual({ error: "Finding is not on the board." });
    expect((await h.get(ALICE, "/posture")).body).toContain("No full scan has written its results yet.");
  });

  it.each([false, true])("marks posture counts unknown on a board failure (live snapshot %s)", async (live) => {
    const h = await consoleHarness();
    if (live) h.deps.live = new DemoScenario("quiet", { wall: () => NOW.getTime() });
    h.deps.store.dashboard = () => Promise.reject(new Error("dashboard unavailable"));
    for (const path of ["/posture", "/now/live?page=posture"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).toContain(live ? 'data-sect="posture"' : 'data-sect="vulns"');
      expect(res.body, path).toContain("Scan results read failed.");
      expect(res.body, path).toContain("The latest findings are unknown.");
      expect(res.body, path).toContain('href="/posture">Retry this page</a>');
      expect(res.body, path).not.toContain("dashboard unavailable");
      expect(res.body, path).not.toContain("data-posture-open");
      expect(res.body, path).not.toContain("0 open · 0 critical");
      expect(res.body, path).not.toContain("No full scan has written its results yet.");
      expect(res.body, path).not.toContain("No full scan has finished on this install");
    }
  });

  it("keeps rule and live pages available when the current board cannot be read", async () => {
    const h = await consoleHarness();
    h.deps.store.dashboard = () => Promise.reject(new Error("dashboard unavailable"));
    for (const path of [
      "/rules/updates",
      "/rules/V-001",
      "/footprint",
      "/agents",
      "/now/live?page=footprint",
      "/now/live?page=agents",
    ]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).not.toBe(500);
      expect(res.body, path).not.toContain("dashboard unavailable");
    }
  });

  it("renders the read-failure banner on every shell-rendered GET page walked directly from ROUTES, plus any new route added tomorrow", async () => {
    const { L } = twoKeepers();
    const board = dashboardInput();
    const finding = board.findings[0];
    if (finding === undefined) throw new Error("missing fixture finding");

    const h = await consoleHarness();
    h.clock.now = new Date(NOW);
    h.deps.store.dashboard = () => Promise.resolve(board);
    h.deps.authority = {
      fold: () => Promise.resolve(foldLedger(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    h.deps.license = () => Promise.reject(denied);

    const getRoutes = ROUTES.filter((r) => r.method === "GET" && r.public !== true);
    expect(getRoutes.length).toBeGreaterThan(30);

    const shellChecked: string[] = [];
    const missingBanner: string[] = [];
    for (const route of getRoutes) {
      const path = samplePathForTemplate(route.template, board.run.run_id, finding.fid || dashFid(1));
      expect(route.pattern.test(path), `sample path ${path} must match ${route.template}`).toBe(true);
      const res = await h.get(ALICE, path);
      if (path === "/ledger/1") {
        expect(res.status).toBe(200);
        expect(res.body).toContain("decision: 1 keeper.invite");
      }
      const contentType = res.headers["content-type"] ?? "";
      if (!contentType.startsWith("text/html") || !/<main id="main"[^>]*>/.test(res.body)) continue;
      shellChecked.push(route.template);
      auditPage(res.body, path);
      if (
        !res.body.includes('aria-label="Read failures"') ||
        !res.body.includes("License status read failed. The console role lacks permission.") ||
        !res.body.includes(`href="${path}">Retry this page</a>`)
      ) {
        missingBanner.push(`${route.template} (${path}, status ${res.status})`);
      }
    }

    // Verify key pages previously omitted from the 12-path list are covered by walking ROUTES.
    for (const required of [
      "/f/:id",
      "/runs/:run_id",
      "/rules",
      "/rules/:id",
      "/posture",
      "/agents",
      "/defend",
      "/passkeys",
      "/ledger",
      "/pending",
      "/harden",
      "/install/pieces",
      "/install/reference/:section",
    ]) {
      expect(shellChecked, `expected ${required} to render a shell page`).toContain(required);
    }
    expect(missingBanner).toEqual([]);
    const version = (await h.get(ALICE, "/install/reference/version")).body;
    auditCommands(version.split("<main")[1]?.split("</main>")[0] ?? "", "/install/reference/version");
    const resend = (version.match(COPY_CONTROL) ?? []).filter((block) => block.includes("warden door reissue"));
    expect(resend).toHaveLength(1);
    expect(resend[0]).toContain("AWS administrator session");
    expect(resend[0]).not.toMatch(/Danger|reset-used/);

    // A brand-new route added tomorrow gets the read-failure banner without being listed anywhere.
    const futureRoute: Route = {
      method: "GET",
      pattern: /^\/future-surface$/,
      template: "/future-surface",
      role: "viewer",
      async handle(ctx) {
        await ctx.deps.store.hourly?.().catch(() => null);
        return html(
          200,
          shell({
            title: "Future",
            nonce: ctx.nonce,
            instance: ctx.deps.config.config.instance_id,
            role: ctx.role,
            active: null,
            body: "<h1>Future</h1><p>Added tomorrow.</p>",
          }),
        );
      },
    };
    h.deps.store.hourly = () => Promise.reject(denied);
    const futureRes = await handleConsoleRequest(
      {
        method: "GET",
        url: "/future-surface",
        headers: browserHeaders(h.deps.identity, ALICE, "GET", "/future-surface"),
        body: "",
      },
      h.deps,
      [...ROUTES, futureRoute],
    );
    expect(futureRes.status).toBe(200);
    expect(futureRes.body).toContain('aria-label="Read failures"');
    expect(futureRes.body).toContain("Change check history read failed. The console role lacks permission.");
    expect(futureRes.body).toContain('href="/future-surface">Retry this page</a>');
  });

  it("tracks display read failures and shown state by read id so identical labels never suppress each other", async () => {
    const h = await consoleHarness();
    const denied = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const timedOut = Object.assign(new Error("TimeoutError"), { name: "TimeoutError" });

    const out = await withDisplayReads(h.deps, "GET", "/cases", () => {
      noteDisplayReadFailure("live.snapshot", denied);
      noteDisplayReadFailure("live.versionedSnapshot", timedOut);

      const taken = takeDisplayReadFailure("live.snapshot");
      expect(taken).toContain("Live case record read failed. The console role lacks permission.");
      expect(displayReadFailureShown("live.snapshot")).toBe(true);
      expect(displayReadFailureShown("live.versionedSnapshot")).toBe(false);

      return Promise.resolve(showDisplayReadFailures('<main id="main"><h1>Cases</h1></main>', "/cases"));
    });

    expect(out).toContain('aria-label="Read failures"');
    expect(out).toContain("Live case record read failed. The read timed out.");
  });
});

function auditPage(body: string, path: string) {
  const main = (body.split("<main")[1]?.split("</main>")[0] ?? "").replace(
    /<(script|style|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi,
    "",
  );
  const text = main.replace(/<[^>]+>/g, " ");
  if (/could not be read|unavailable|cannot tell/i.test(text)) {
    expect(main, path).toMatch(/(?:did not|failed|lacks permission|returned no|incomplete|missing)/i);
    expect(main, path).toMatch(/Retry|reload|check |nothing to do/i);
  }
  auditCommands(main, path);
}

function checkCommand(block: string, path: string) {
  const cmd = (block.match(/<code class="mono">([^<]+)<\/code>/)?.[1] ?? "")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
  expect(cmd, path).not.toBe("");
  expect(cmd, path).not.toMatch(/<[^<>\n]+>/);
  const fields = cmd.match(/\$\{WARDEN_[^}]+\}/g) ?? [];
  for (const field of fields) expect(field, path).toMatch(/^\$\{(WARDEN_\w+):\?Set \1\}$/);
  if (cmd.includes("--root-sha256="))
    expect(cmd, path).toContain(`--root-sha256="\${WARDEN_ROOT_SHA256:?Set WARDEN_ROOT_SHA256}"`);
  if (cmd.includes("ParameterKey=Regions,ParameterValue="))
    expect(cmd, path).toContain(
      `\${WARDEN_REGION_1:?Set WARDEN_REGION_1}"'\\,'"\${WARDEN_REGION_2:?Set WARDEN_REGION_2}`,
    );
  if (cmd.includes("WARDEN_KEY:")) expect(cmd, path).not.toContain('""$');
  if (/^warden door reissue /.test(cmd)) expect(block.includes("Danger."), path).toBe(cmd.includes("--reset-used"));
  if (
    /^warden authority (?:verify|show) .*--from\b|^warden (?:license check|version --trust)|\bverify --to /.test(cmd)
  ) {
    expect(block, path).toContain("No AWS permissions needed.");
    expect(block, path).not.toMatch(/wardensec-auditor|administrator|Danger\.|· wardensec/);
  } else if (/^warden (?:license$|defend undo --print)/.test(cmd)) {
    expect(block, path).toContain("wardensec-auditor");
    expect(block, path).not.toMatch(/Danger\.|analyst/);
  }
  if (cmd === "warden footprint --after-uninstall") expect(block, path).toContain("AWS administrator session");
  if (
    /\baws \S+ (?:admin-|cancel-|create-|delete-|deploy\b|detach-|disable-|enable-|execute-|modify-|put-|remove-|revoke-|set-|update-|rb\b|rm\b)/.test(
      cmd,
    )
  ) {
    expect(block, path).toContain("Danger.");
    expect(block, path).toContain("AWS administrator session");
    expect(block, path).not.toContain("read access to the named AWS resource");
    if (cmd.includes("kubectl "))
      expect(block, path).toContain(
        /\bkubectl .*?\b(?:delete|annotate)\b/.test(cmd)
          ? "administrator of the selected Kubernetes cluster"
          : "read access to the selected Kubernetes cluster",
      );
  }
  if (/^kubectl (?:.* )?(?:annotate|apply|delete|edit|patch|replace|scale)\b/.test(cmd)) {
    expect(block, path).toContain("Danger.");
    expect(block, path).toContain("administrator of the selected Kubernetes cluster");
  }
  expect(cmd, path).not.toMatch(
    /^(?:kubectl (?:edit|delete)|aws s3 rm|aws cloudformation deploy|aws iam remove-client-id-from-open-id-connect-provider)$/,
  );
}

const COPY_CONTROL =
  /<span class="terminal-command">[\s\S]*?<\/code>\s*<button[^>]+data-copy[^>]*>Copy<\/button>(?:<\/span>|<\/pre>(?:<\/details>)?<\/div>)/g;

function auditCommands(main: string, path: string) {
  const bare = main.replace(COPY_CONTROL, (block) => {
    expect(block, path).toMatch(/Runs on /);
    checkCommand(block, path);
    return "";
  });
  expect(bare.replace(/<[^>]+>/g, " ").match(/\bwarden (?:[a-z][\w-]*|--root)\b/g) ?? [], path).toEqual([]);
  expect(main, path).not.toMatch(/`warden\s/);
}

const readGap =
  /\b(?:(?:could not|cannot(?= read (?:the |its )?ledger)|failed to|unable to) (?:be )?(?:read|load|fetch|list|retrieve|verify the current trail|fetched|loaded|retrieved|listed)\b|[\w…]+ is (?:unreadable|missing)(?=[.!?]|$)|unavailable|cannot tell|(?<!does )(?<!did )not read)\b/i;
const cause =
  /\b(?:because|denied|did not|returned no|no usable|incomplete|failed|missing|timed out|throttling|not among|cannot list|unconfirmed|lacks permission|refused|has no address)\b/i;
const next =
  /(?:^|[.!?:;·)]\s+|\bthen )(?:retry\b|reload\b|check |review |open |nothing to (?:do|change)\b|re-render |try again\b|wait\b|refresh\b|ask |verify |run |see (?!help\b))/i;

function readStatus(text: string) {
  return (
    text === STATUS_WORDS.unknown ||
    text.toLowerCase() === NOT_READ_LABEL.toLowerCase() ||
    text === "Recent use not read" ||
    /^Not read by this (?:environment|install)'s policy$/.test(text)
  );
}
function bareRead(text: string) {
  const at = next.exec(text.slice(1))?.index;
  return readGap.test(text) && (at === undefined || !cause.test(text.slice(0, at + 1)) || /\bSee Help\.?$/i.test(text));
}

// Inspect the words in the element itself. A page may also offer Help, but a
// topic keyword elsewhere on the page cannot explain a failed request.
function readMessages(file: string, source: string) {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const messages: { line: number; words: string }[] = [];
  const constants = new Map<string, ts.Expression>();
  for (const stmt of tree.statements) {
    if (!ts.isVariableStatement(stmt) || !(stmt.declarationList.flags & ts.NodeFlags.Const)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.initializer) constants.set(decl.name.text, decl.initializer);
    }
  }
  const join = (left: string[], right: string[]) => left.flatMap((a) => right.map((b) => a + b)).slice(0, 64);
  function rendered(node: ts.Node, seen = new Set<string>()): string[] {
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node)) return rendered(node.expression, seen);
    if (ts.isStringLiteralLike(node)) return [node.text];
    if (ts.isConditionalExpression(node)) return [...rendered(node.whenTrue, seen), ...rendered(node.whenFalse, seen)];
    if (ts.isIdentifier(node)) {
      const def = constants.get(node.text);
      if (def && !seen.has(node.text)) return rendered(def, new Set([...seen, node.text]));
    }
    if (ts.isTemplateExpression(node))
      return node.templateSpans.reduce(
        (a, span) =>
          join(
            a,
            rendered(span.expression, seen).map((part) => part + span.literal.text),
          ),
        [node.head.text],
      );
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken)
      return join(rendered(node.left, seen), rendered(node.right, seen));
    if (ts.isPropertyAccessExpression(node) && node.getText() === "OBSERVED_WORDS.topic_retry")
      return [OBSERVED_WORDS.topic_retry];
    return ["…"];
  }
  function visit(node: ts.Node) {
    if (
      (ts.isStringLiteralLike(node) ||
        ts.isTemplateExpression(node) ||
        (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken)) &&
      !ts.isLiteralTypeNode(node.parent) &&
      !ts.isImportDeclaration(node.parent) &&
      !ts.isExportDeclaration(node.parent) &&
      !(ts.isPropertyAssignment(node.parent) && node.parent.name === node)
    ) {
      const call = node.parent;
      const messagesHere =
        ts.isCallExpression(call) &&
        ((call.expression.getText() === "failureMessage" && call.arguments[0] === node) ||
          (["takeDisplayReadFailure", "sourceFailure"].includes(call.expression.getText()) &&
            call.arguments[1] === node))
          ? rendered(node).flatMap((subject) =>
              call.arguments[2]
                ? rendered(call.arguments[2]).map((step) =>
                    [subject, recovery.unavailable[0], destinations[step as ReadDestination]].join(" "),
                  )
                : [[subject, ...recovery.unavailable].join(" ")],
            )
          : rendered(node);
      for (const text of new Set(messagesHere)) {
        const words = text
          .replace(/<[^>]*>/g, " ")
          .replace(/\s+/g, " ")
          .trim();
        if (
          readGap.test(words) &&
          !/^[-_.\w]+$/.test(words) &&
          !readStatus(words) &&
          !/^(?:\/\*|\(function \()/.test(words)
        )
          messages.push({ line: tree.getLineAndCharacterOfPosition(node.getStart()).line + 1, words });
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return messages;
}

// Warden's one state while its records do not load. The link beside it is the next step, and the list of failed reads on
// the same page names each source with its cause.
const unknownState = [null, "…"].flatMap((at) => {
  const { lead, rest } = STATE_LINES.unknown(at);
  return [lead, sentenceText(rest)];
});
const isUnknownState = (words: string) => unknownState.some((said) => words.startsWith(said.split("…")[0] ?? said));
const unknownAct = STATE_LINES.unknown(null).act?.label;

it("rejects a bare read failure even with a Help keyword, split text or a check noun", () => {
  // Status chips have no subject. Full messages, including the same words with punctuation, still need both parts.
  expect(readMessages("status.ts", 'const states = ["Not read","Not checked"];')).toEqual([]);
  expect(readStatus("Not read by this install's policy")).toBe(true);
  for (const statement of ["This format is one Warden does not read.", "The hourly scan did not read clusters."])
    expect(readGap.test(statement)).toBe(false);
  for (const example of [
    '"The enabled Region list for the scan could not be read."',
    `\`\${n} places in the scan could not be read.\``,
    '"The ledger could not " + "be read."',
    '"The ledger could not " + ("be read.")',
    '"Inventory not read."',
    '"Not read."',
    '"Inventory not read"',
    '"Inventory not read by the scan."',
    '"Inventory not read by the policy engine."',
    '"Live case actions could not be read."',
    '"The check failed. Data unavailable."',
    '"The case could not be read because the request failed. See Help."',
    'failureMessage("Could not read the case.",cause,"See Help.")',
    `\`\${n} \${n===1?"place could not be":"places could not be"} read.\``,
    `\`Coverage \${NOT} be read.\``,
    ...["is unreadable", "failed to load", "could not be fetched", "is missing", "could not be loaded"].map(
      (term) => `"The trail log group ${term}."`,
    ),
    '"Warden could not list the trail log group."',
    `\`The case could \${"not"} be read.\``,
  ]) {
    const messages = readMessages("sample.ts", `const NOT="could not";const value=${example};`);
    expect(
      messages.some(({ words }) => bareRead(words)),
      example,
    ).toBe(true);
  }
});

it("walks every console word source and rejects read gaps without specific recovery", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const root = new URL("./", import.meta.url);
  const messages = readdirSync(root, { recursive: true, encoding: "utf8" })
    .filter((file) => file.endsWith(".ts") && !file.endsWith(".test.ts") && !file.includes("__fixtures__/"))
    .flatMap((file) => readMessages(file, readFileSync(new URL(file, root), "utf8")).map((m) => ({ file, ...m })));
  expect(messages.length).toBeGreaterThan(160);
  expect(messages.filter(({ words }) => bareRead(words) && !isUnknownState(words))).toEqual([]);
});

it("requires a cause and action in each Install read message before page guidance is added", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const root = new URL("./", import.meta.url);
  const messages = readdirSync(root, { recursive: true, encoding: "utf8" })
    .filter(
      (file) =>
        /^(pages|words|model)\/(install|health|footprint|params|uninstall|advisory-fetch|version|proactive|verdict|own-health|read-failures)[^/]*\.ts$/.test(
          file,
        ) && !file.endsWith(".test.ts"),
    )
    .flatMap((file) =>
      readMessages(file, readFileSync(new URL(file, root), "utf8")).map((m) => ({ file, text: m.words })),
    );
  expect(messages.length).toBeGreaterThan(30);
  expect(messages.filter(({ text }) => bareRead(text) && !isUnknownState(text))).toEqual([]);
  for (const sample of [
    "The enabled Region list could not be read.",
    "The console cannot tell whether a release is newer because the bucket is missing.",
    "Cannot tell. Check the bucket.",
    "The service cannot tell whether the bucket is current.",
    "Data unavailable. Reload Install.",
    "Status unavailable because the record is missing.",
  ])
    expect(bareRead(sample)).toBe(true);
});

it.each(["eks", "ecs"] as const)("checks copied commands in the real %s runbooks", async (hosting) => {
  const book = buildRunbooks(join(ROOT, "runbooks"));
  const h = await consoleHarness([]);
  Object.assign(h.deps.config, { hosting });
  h.deps.runbooks = () => ({ ...book, pages: [...book.pages] });
  let count = 0;
  for (const entry of book.pages) {
    const path = `/runbooks/${entry.id}`;
    const res = await h.get(ALICE, path);
    if (res.status === 404 && entry.id !== "R-01" && entry.id !== "R-console-edge") continue;
    expect(res.status, path).toBe(200);
    const main = res.body.split("<main")[1]?.split("</main>")[0] ?? "";
    auditCommands(main, path);
    if (hosting === "ecs") {
      expect(main, path).not.toContain("warden cluster preflight");
      if (entry.id === "R-01") expect(main).not.toContain("run left it, from the manifest alone");
    }
    const prose = main.replace(COPY_CONTROL, "");
    expect(
      prose.match(
        /<code[^>]*>\s*(?:aws|kubectl|helm|curl|chronyc|eksctl|docker|jq|openssl|git|npm|npx|sudo|cat|chmod) [^<]+/g,
      ) ?? [],
      path,
    ).toEqual([]);
    expect(prose.match(/<pre><code>[^<]*(?:aws |kubectl |# WRITES)[^<]*<\/code>/g) ?? [], path).toEqual([]);
    if (entry.id === "R-01" && hosting === "eks") expect(main).toContain("warden cluster preflight ");
    const blocks = main.match(COPY_CONTROL) ?? [];
    count += blocks.length;
    if (entry.id === "R-flowlogs") {
      expect(main).toContain("assumed-role/&lt;name&gt;/&lt;session&gt;");
      expect(main).toContain("aws cloudformation create-stack");
    }
    if (entry.id === "R-missed-run" && hosting === "eks") {
      const job = blocks.find((block) => block.includes("create job"));
      expect(job).toContain("Danger.");
      expect(job).toContain("administrator of the selected Kubernetes cluster");
    }
    if (entry.id === "R-upkeep") expect(main).toContain("aws cloudwatch set-alarm-state");
    if (entry.id === "R-authority-stray")
      expect(main).toContain(`warden authority verify --from &quot;\${WARDEN_FILE:?Set WARDEN_FILE}&quot;`);
    if (entry.id === "R-09" && hosting === "eks") {
      expect(prose).toContain("change it in the GitOps repository that owns it, not on the cluster");
      expect(blocks.some((block) => block.includes("kubectl delete clusterrolebinding"))).toBe(true);
    }
    if (entry.id === "R-01" && hosting === "eks") expect(prose).toContain("aws s3 rm");
    if (entry.id === "R-console-edge") {
      expect(blocks.some((block) => block.includes("warden edge stop</code>"))).toBe(true);
      expect(blocks.some((block) => block.includes("warden edge start</code>"))).toBe(true);
    }
    for (const block of blocks) {
      if (/>warden (?:uninstall|edge (?:remove|stop))\b/.test(block)) expect(block).toContain("Danger.");
      const cmd = block.match(/<code class="mono">([^<]+)<\/code>/)?.[1] ?? "";
      expect(cmd, path).not.toBe("");
      expect(cmd, `Incomplete command on ${path}: ${cmd}`).not.toMatch(
        /^warden (edge|show|alerts confirm|defend undo --print)$/,
      );
      if (/\$\{WARDEN_/.test(cmd))
        expect(block, path).toContain("Set the required inputs for this installation before running.");
      if (cmd.startsWith("warden alerts confirm"))
        expect(block, path).toContain(
          "Runs on the setup machine with this account’s AWS session and sns:ConfirmSubscription permission.",
        );
      if (cmd.startsWith("warden ")) expect(cmd, path).not.toMatch(/&lt;[^&]+&gt;/);
      if (/^warden (?:footprint|verify|show|authority|edge start)\b/.test(cmd))
        expect(block, path).not.toContain("Danger.");
      if (/^warden edge (?:stop|start)\b/.test(cmd)) expect(block, path).toContain("as an installation approver");
      if (/^warden (?:authority (?:show|verify|export)|verify --defend)\b/.test(cmd) && !cmd.includes("--from"))
        expect(block, path).toContain("wardensec-auditor");
      if (
        /^aws .* (?:update-access-key|execute-change-set|detach-user-policy|delete-object|delete-pod-identity-association)\b|^kubectl .*?\bdelete\b|# WRITES/.test(
          cmd,
        )
      )
        expect(block, path).toContain("Danger.");
      if (/^aws \S+ (get-|list-|describe-)|^kubectl (?:-n \S+ )?get /.test(cmd))
        expect(block, path).not.toContain("Danger.");
    }
  }
  expect(count).toBeGreaterThan(50);
});

it("keeps the supplemental Help references connected across console sources", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const words = new URL("./", import.meta.url);
  const matches = readdirSync(words, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.includes("__fixtures__/"))
    .flatMap((file) => {
      const text = readFileSync(new URL(file, words), "utf8");
      return text
        .split("\n")
        .filter(
          (line) => !/^\s*(?:\/\/|\*)/.test(line) && /\b(could not be read|unavailable|cannot tell)\b/i.test(line),
        );
    });
  expect(matches.length).toBeGreaterThan(50);
  for (const line of matches) {
    const body = showDisplayReadFailures(`<main id="main"><p>${escHtml(line)}</p></main>`, "/install");
    const id = /<p aria-describedby="(read-guidance-[a-z]+)">/.exec(body)?.[1];
    expect(id, line).toBeDefined();
    const explanation = body.split(`<p id="${id}">`)[1]?.split("</p>")[0];
    expect(explanation, line).toMatch(/did not|could not confirm|unconfirmed/i);
    expect(explanation, line).toMatch(/reload|retry|check |nothing to do/i);
  }
});

it.each(["denied", "null", "partial"])(
  "explains each rendered Install read failure without relying on Help (%s)",
  async (mode) => {
    const h = await consoleHarness();
    const denied = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
    const unavailable = mode === "denied" ? denied : async () => null;
    const { L } = twoKeepers();
    h.deps.authority = {
      fold: mode === "denied" ? denied : async () => foldLedger(L),
      invoke: denied,
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    Object.assign(h.deps, {
      gateAdoption: unavailable,
      gateDoors: unavailable,
      installStackObservation: unavailable,
      advisoryStatus: unavailable,
      hubParameterStack: unavailable,
      footprint: unavailable,
      installDaemonSets: unavailable,
      defendDeployment: unavailable,
      whoCanChange: unavailable,
      health: unavailable,
      installAlarms: mode === "partial" ? async () => ({ at: NOW.toISOString(), alarms: null }) : unavailable,
      installTopics:
        mode === "partial" ? async () => ({ at: NOW.toISOString(), pager: null, notice: null }) : unavailable,
    });
    const lines = new Set<string>();
    for (const path of [
      "/",
      "/install",
      "/install/reference/health",
      "/install/reference/parameters",
      "/install/pieces",
      "/needs",
      "/settings",
      "/install/reference/version",
      "/install/reference/uninstall",
      "/install/reference/door",
    ]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const main = res.body.split("<main")[1]?.split("</main>")[0] ?? "";
      for (const m of main.matchAll(
        /<(li|p|dd|td|summary|h[1-6]|span|strong)\b[^>]*>(?:(?!<\/?(?:li|p|dd|td)\b)[\s\S])*?<\/\1>/g,
      )) {
        const text = m[0]
          .replace(/<span class="(?:need-status|tile-state|status-pill [^"]+)">[^<]*<\/span>/g, " ")
          .replace(/<[^>]+>/g, " ")
          .replace(/\s+/g, " ")
          .trim();
        if (readGap.test(text) && !readStatus(text) && !/^\d+ health checks? needs? attention$/.test(text))
          lines.add(text);
      }
    }
    expect(lines.size).toBeGreaterThan(3);
    expect([...lines].filter((line) => bareRead(line) && !isUnknownState(line))).toEqual([]);
  },
);

it.each([
  ["AccessDenied", "The console role lacks permission."],
  ["ThrottlingException", "The source throttled the request."],
  ["TimeoutError", "The read timed out."],
  ["Error", "The request failed without a specific reason."],
])("reports only the observed failure of a lane or SNS request (%s)", async (name, reason) => {
  const h = await consoleHarness();
  const refused = () => Promise.reject(Object.assign(new Error("request failed"), { name }));
  const { L } = twoKeepers();
  h.deps.authority = {
    fold: async () => foldLedger(L),
    invoke: refused,
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  Object.assign(h.deps, {
    laneLastCycle: refused,
    laneHealth: refused,
    laneReceipts: refused,
    installTopics: refused,
  });
  // Settings opens as an index now, so each reading is asked of its section page.
  for (const path of ["/", "/install", "/install/reference/health", "/settings?tab=watching"]) {
    const { body } = await h.get(ALICE, path);
    if (path === "/") {
      expect(body).toContain('data-warden-state="unknown"');
      const reads = body.match(/<aside[^>]*aria-label="Read failures"[\s\S]*?<\/aside>/)?.[0] ?? "";
      expect(reads).toContain(reason);
      expect(reads).toContain('href="/">Retry this page</a>');
    }
    if (path !== "/") {
      const line = body.match(/Live-event reader: Read failed at [^<]+/)?.[0] ?? "";
      expect(line, path).toContain(`${reason} Retry the live-event reader in Health.`);
      expect(line?.match(/Retry /g)).toHaveLength(1);
    }
    if (path === "/install") {
      expect(body).toContain(`Alert subscriptions read failed. ${reason}`);
      expect(body).toContain("SNS subscription read failed");
    }
  }
});

it("explains release, advisory and live-action gaps in the message itself", async () => {
  const { VERSION_WORDS } = await import("./words/version.js");
  const { KNOWLEDGE_WORDS } = await import("./words/vulns.js");
  const { SHELL_EMPTY_WORDS } = await import("./words/rail.js");
  for (const words of [
    VERSION_WORDS.adopted_unknown,
    VERSION_WORDS.latest_unwired,
    KNOWLEDGE_WORDS.unread,
    SHELL_EMPTY_WORDS.needs_live_unread,
  ]) {
    expect(words).toMatch(/not among|cannot list|failed|did not|no usable/);
    expect(words).toMatch(/retry|reload|check |review |open /i);
  }
});

const faults = [
  ["AccessDenied", "denied", "The console role lacks permission."],
  ["ThrottlingException", "throttled", "The source throttled the request."],
  ["TimeoutError", "timed out", "The read timed out."],
] as const;

it.each(faults)(
  "matches observed %s failures to source and recovery on every routed page",
  async (name, cause, explanation) => {
    const h = await consoleHarness();
    const board = dashboardInput();
    const { L } = twoKeepers();
    const fail = () => Promise.reject(Object.assign(new Error("opaque failure"), { name }));
    const folded = foldLedger(L);
    const genesis = folded.genesis;
    if (!genesis) throw new Error("Expected an installed hub");
    // Include a hub Region with an independent forwarding stack as well as
    // the routes that depend on the home reader.
    h.deps.authority = {
      fold: async () => ({
        ...folded,
        genesis: {
          ...genesis,
          hub: {
            account_id: L.account,
            home_region: "us-east-1",
            install_id: L.instance,
            cluster_arn: `arn:aws:eks:us-east-1:${L.account}:cluster/main`,
          },
        },
        policy: { ...folded.policy, "scope.regions": { mode: "only" as const, regions: ["us-east-1", "eu-west-1"] } },
      }),
      invoke: fail,
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
    };
    h.deps.store.dashboard = async () => board;
    h.state.getFindings = fail;
    const sources = [
      "license",
      "installStackObservation",
      "installTopics",
      "laneLastCycle",
      "laneHealth",
      "laneReceipts",
      "regionalAudit",
      "healthDetail",
      "hubParameterStack",
      "installAlarms",
      "installDaemonSets",
      "advisoryStatus",
      "caseNotices",
      "assurance",
      "footprint",
    ];
    const controls = Object.fromEntries(sources.map((s) => [s, Reflect.get(h.deps, s)]));
    controls.installAlarms = () =>
      Promise.resolve({
        at: NOW.toISOString(),
        alarms: [{ name: "wardensec-deadman", pages: true, state: "OK", condition: null, since: null }],
      });
    controls.license = () =>
      Promise.resolve({ status: { state: "unlicensed" }, now: { early: NOW.getTime(), late: NOW.getTime() } });
    const failures = Object.fromEntries(sources.map((s) => [s, fail]));
    Object.assign(h.deps, failures);
    const newText = new Set<string>();
    const presentation = new Set<string>([
      ...Object.values(VERDICT_STRIP_LABELS),
      ...Object.values(STATUS_WORDS),
      ...Object.values(OBSERVED_ACTS).map((x) => escHtml(x.text)),
      CASE_ALERT_WORDS.title,
      VERDICT_GAPS.lane_unread,
      VERDICT_GAPS.window_read_failed_action,
    ]);

    const seen = new Set<string>();
    let evidenceChecked = false;
    const paths = new Set(
      ROUTES.filter((r) => r.method === "GET" && !r.public).map((route) =>
        samplePathForTemplate(route.template, board.run.run_id, board.findings[0]?.fid ?? dashFid(1)),
      ),
    );
    for (const path of paths) {
      const trace = captureDiagnostics();
      const res = await h.get(ALICE, path).finally(trace.restore);
      if (!res.headers["content-type"]?.startsWith("text/html") || !res.body.includes('<main id="main"')) continue;
      const main = res.body.split('<main id="main"')[1]?.split("</main>")[0] ?? "";
      if (path.startsWith("/findings/") && main.includes("data-technical-record")) {
        expect(main, path).toContain(`The finding&#39;s evidence could not be read just now. ${explanation}`);
        evidenceChecked = true;
      }
      const rows = [...main.matchAll(/<li data-read-source="([^"]+)" data-read-cause="([^"]+)">([^<]+)<\/li>/g)];
      expect(rows.length, path).toBeGreaterThan(0);
      for (const [, id, observed, line] of rows) {
        expect(observed, `${path} ${id}`).toBe(cause);
        expect(line, path).toBe(escHtml(readFailureSentence(id ?? "", cause)));
        expect(line, path).toContain(explanation);
        expect(line, path).toMatch(/Ask an administrator|Retry |Wait /);
      }
      if (res.status === 200) seen.add(path);
      {
        Object.assign(h.deps, controls);
        const normal = await h.get(ALICE, path);
        Object.assign(h.deps, failures);
        const text = (html: string) =>
          html
            .split('<main id="main"')[1]
            ?.split("</main>")[0]
            ?.replace(
              /<aside[^>]*aria-label="Read failures"[\s\S]*?<\/aside>|<(script|style|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi,
              "",
            )
            .split(/<[^>]+>/)
            .map((x) => x.replace(/\s+/g, " ").trim())
            .filter((x) => x.length > 0) ?? [];
        const otherwise = new Set(text(normal.body));
        for (const part of text(res.body)) {
          if (otherwise.has(part) || presentation.has(part)) continue;
          // The one state of Warden, with its button. The rows checked above name each source and its cause.
          if (part === unknownAct || isUnknownState(part.replaceAll("&#39;", "'"))) continue;
          // The last known state stands for a quarter of an hour, with the time of its last read.
          if (/[ ,](?:Last read|read) at \d\d:\d\d UTC\.?$/.test(part)) continue;
          // Counts, scope rows and provenance change with the observed
          // state. Check the source's recovery in the same render.
          if (/^\d+ health checks? needs? attention$/.test(part)) continue;
          if (
            /^(?:SNS,|Live event receipts · .+ UTC|The tiles read: full scan record from \d+ days? ago\.)$/.test(part)
          )
            continue;
          if (
            /^(?:\d+ of \d+ Regions covered; unread: [\w, -]+\.|[\w-]+ · \d{12} · Could not read forwarding status \(REGION_READ_FAILED\))$/.test(
              part,
            )
          ) {
            expect(main, path).toContain(explanation + " " + destinations.forwarding);
            expect(main, path).toContain(explanation + " " + destinations.reader);
            continue;
          }
          if (part.includes(explanation)) {
            let unmatched = part;
            for (const message of trace.issued)
              if (message.includes(explanation)) unmatched = unmatched.replaceAll(message, "");
            expect(unmatched.includes(explanation), path + " " + part).toBe(false);
            continue;
          }
          newText.add(part);
        }
      }
    }
    expect([...newText]).toEqual([]);
    expect(evidenceChecked).toBe(true);
    expect(seen.size).toBeGreaterThan(30);
    for (const path of ["/posture", "/overview", "/findings", "/settings", "/install", "/"])
      expect(seen, path).toContain(path);
  },
);

it.each(faults)("keeps %s stack observations distinct from first use", async (name, cause, explanation) => {
  const h = await consoleHarness([], { empty: true, edge: true });
  h.deps.footprint = async () => null;
  h.deps.installStackObservation = () => Promise.reject(Object.assign(new Error("fixture"), { name }));
  for (const path of ["/install", "/install/pieces"]) {
    const html = (await h.get(ALICE, path)).body;
    const roles = html.match(/<div class="observed-roles"[^>]*>[\s\S]*?<\/div>/)?.[0] ?? "";
    expect(roles, path).toContain(explanation);
    expect(roles, path).toContain(escHtml(readFailureSentence("installStackObservation", cause)));
    expect(roles, path).not.toMatch(/after the first full scan|has been read yet/);
  }
});

it("separates an unknown setting from a failed ledger read", async () => {
  const h = await consoleHarness();
  const { L } = twoKeepers();
  h.deps.authority = {
    fold: async () => foldLedger(L),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  const unknown = await h.get(ALICE, "/settings/change/not.a.setting");
  expect(unknown.status).toBe(404);
  expect(unknown.body).toContain("There is no setting by that name");
  expect(unknown.body).not.toContain("signed setting lookup failed");
  h.deps.authority.fold = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
  const denied = await h.get(ALICE, "/settings/change/scan.interval_seconds");
  expect(denied.status).toBe(503);
  expect(denied.body).toContain("Cannot read the signed record");
  expect(denied.body).toContain("The console role lacks permission.");
});
it.each([
  ...faults,
  ["NoSuchKey", "missing", "No matching record was found."],
  ["SyntaxError", "unreadable", "The stored data failed validation."],
  ["Error", "unavailable", "The request failed without a specific reason."],
] as const)("formats a classified %s badge with one concrete next step", (name, cause, explanation) => {
  const err = Object.assign(new Error("internal detail"), { name });
  expect(readCauseOf(err)).toBe(cause);
  const sentence = readFailureSentence("laneHealth", cause);
  const badge = readFailedBadge({ source: "laneHealth", cause, readAt: NOW.toISOString() });
  for (const line of [sentence, badge]) {
    expect(line).toContain(explanation);
    expect(line.match(/\b(?:Ask |Check |Retry |Wait |Reload )/g)).toHaveLength(1);
    expect(line).not.toContain("internal detail");
  }
});

it("keeps absence, validation, and incomplete history distinct and gives one recovery per message", async () => {
  const { VULN_PAGE_WORDS } = await import("./words/vulns.js");
  const { PASSKEY_WORDS } = await import("./words/passkeys.js");
  const { LEDGER_WORDS } = await import("./words/ledger.js");
  const { CASE_PLAN_REFUSED_WORDS } = await import("./words/case-response.js");
  const { CASE_DECIDE_WORDS } = await import("./words/case-decide.js");
  const { EXCEPTION_REFUSAL_WORDS } = await import("./words/exceptions.js");
  expect(VULN_PAGE_WORDS.nothing_enabled).toContain("Warden has not read any software list yet.");
  expect(VULN_PAGE_WORDS.nothing_enabled).not.toMatch(/no software source is enabled|options below/);
  expect(CASE_PLAN_REFUSED_WORDS.creation_unread).toContain("event index is incomplete");
  expect(CASE_PLAN_REFUSED_WORDS.unread).toContain("could not confirm the case record");
  expect(CASE_PLAN_REFUSED_WORDS.unread).not.toMatch(/timed out|because the request/);
  for (const [text, destination] of [
    [PASSKEY_WORDS.ledger_unread, "console log"],
    [LEDGER_WORDS.failed_read, "Retry"],
    [LEDGER_WORDS.pending_journal, "Reload"],
    [CASE_DECIDE_WORDS.earlier_unread, "Open the case"],
    [EXCEPTION_REFUSAL_WORDS.contest_unread, "Harden"],
    [EXCEPTION_REFUSAL_WORDS.pass_unread, "Needs you"],
    [VULN_PAGE_WORDS.nothing_enabled, "Check"],
  ] as const) {
    expect(text).toContain(destination);
    expect(text).not.toMatch(/lookup failed|Review Ledger|first inventory is incomplete|alarm lookup/);
    expect(text?.match(/\b(?:check |review |retry\b|try again|open |reload\b|turn on |choose )/gi), text).toHaveLength(
      1,
    );
  }
});

it("treats missing forwarding and case notice replies as gaps instead of empty success", async () => {
  const h = await consoleHarness();
  const { L } = twoKeepers();
  h.deps.authority = {
    fold: async () => foldLedger(L),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  Object.assign(h.deps, { regionalAudit: async () => null, caseNotices: async () => null });
  const home = await h.get(ALICE, "/");
  const settings = await h.get(ALICE, "/settings?tab=alerts");
  expect(home.status).toBe(200);
  expect(home.body).toContain('data-warden-state="unknown"');
  expect(home.body).not.toContain("Warden is working");
  expect(settings.status).toBe(200);
  expect(settings.body).toContain(
    "Warden could not read its record of case alerts. The result is incomplete. Check the notification sender’s delivery records.",
  );
});

it.each(faults)(
  "preserves the %s ledger read on Health and every blocked destination",
  async (name, cause, explanation) => {
    const h = await consoleHarness();
    h.deps.store.dashboard = async () => dashboardInput();
    const fail = () => Promise.reject(Object.assign(new Error("internal detail"), { name }));
    h.deps.authority = { fold: fail, invoke: fail, keeperOf: () => K1, outcomes: new SignOutcomes() };
    const step = {
      denied: "Ask an administrator to check its read permissions.",
      throttled: "Wait a minute before retrying.",
      "timed out": "Retry when the source responds.",
    }[cause];
    for (const path of [
      "/ledger",
      "/pending",
      "/defend",
      "/rules/new",
      "/defend/test-run",
      "/settings",
      "/install",
      "/install/reference/health",
      "/install/reference/version",
      "/install/reference/parameters",
      "/install/reference/placement",
      "/install/reference/door",
    ]) {
      const res = await h.get(ALICE, path);
      const blocked = !path.startsWith("/install") && path !== "/settings";
      expect(res.status, path).toBe(blocked ? 503 : 200);
      const main = res.body.split('<main id="main"')[1]?.split("</main>")[0] ?? "";
      const body = main
        .replace(/<aside[^>]*aria-label="Read failures"[\s\S]*?<\/aside>/g, "")
        .replace(/<[^>]*>/g, " ")
        .replace(/\s+/g, " ");
      const target = blocked || path === "/settings" || path.endsWith("/health") ? body : main;
      expect(target, path).toContain(explanation + " " + step);
      if (blocked || path.endsWith("/health")) expect(body, path).toMatch(/signed record[^.]*\./i);
      if (path.endsWith("/health")) expect(main, path).toContain("data-ledger-read");
      if (path === "/settings")
        expect(main.match(/Cannot read the signed record: changes wait\./g), path).toHaveLength(1);
      expect(res.body, path).not.toContain("Reload the Ledger");
      expect(body, path).not.toMatch(
        /(?:check|open|review) (?:the signed records on )?Ledger\b|Signing passkey required|internal detail/i,
      );
    }
  },
);
it.each(faults)(
  "shows a %s quick-look listing failure at the source and in the banner",
  async (name, cause, explanation) => {
    const h = await consoleHarness();
    const list = h.state.listKeys.bind(h.state);
    h.state.listKeys = (dir, opts) =>
      dir.endsWith("/obs/quick-looks/")
        ? Promise.reject(Object.assign(new Error("opaque"), { name }))
        : list(dir, opts);
    const res = await h.get(ALICE, "/runs");
    expect(res.status).toBe(200);
    expect(res.body).toContain(`data-read-source="quickLooks" data-read-cause="${cause}"`);
    const section = res.body.split('id="quick-looks"')[1]?.split("</section>")[0] ?? "";
    expect(section).toContain(explanation);
    expect(section).not.toContain("because their listing is incomplete");
  },
);
it("does not infer a missing trail value from working or rejected journal reads", async () => {
  const h = await consoleHarness();
  const { L } = twoKeepers();
  h.deps.authority = {
    fold: async () => foldLedger(L),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  for (const failed of [false, true]) {
    if (failed) h.deps.gateJournal = () => Promise.reject(Object.assign(new Error("opaque"), { name: "AccessDenied" }));
    const { body } = await h.get(ALICE, "/settings?tab=watching");
    expect(body).toContain("The current trail log group is unconfirmed.");
    expect(body).not.toContain("because the trail settings are incomplete");
  }
});

it.each(faults)(
  "binds %s failure explanations to the operation, without adding claims or circular advice",
  async (_name, cause, why) => {
    const { LEDGER_WORDS } = await import("./words/ledger.js");
    const { RULE_WORDS } = await import("./words/rules.js");
    const { ALARM_SOURCE_WORDS } = await import("./words/install.js");
    const { LICENCE_WORDS } = await import("./words/settings.js");
    const time = "12 Sep 2026, 10:00 UTC";
    expect(ALARM_SOURCE_WORDS.read_failed(time, cause)).toBe(
      `CloudWatch alarms could not be read at ${time}. ${why} Check cloudwatch:DescribeAlarms access on the console role. If access is allowed, check for throttling in CloudWatch.`,
    );
    expect(LICENCE_WORDS.not_read(cause)).toBe(
      `The console could not read the license this time. Warden keeps watching. ${why} Check the license status in Install.`,
    );
    expect(LEDGER_WORDS.failed_read).toBe(
      "The console could not read the signed record, so it cannot say what it holds. The request failed without a specific reason. Retry after checking the console log.",
    );
    expect(RULE_WORDS.unreachable).toBe(
      "This console cannot read the signed record, so no rule can be written now. The request failed without a specific reason. Retry after checking the console log.",
    );
    for (const n of [1, 2, 12])
      expect(RULE_WORDS.preview_unread(n)).toBe(
        `${n} ${n === 1 ? "place" : "places"} could not be read. The result is incomplete. Check the run’s account and Region coverage.`,
      );
  },
);

it.each(faults)("names the actual %s source on the next-scan line and licence pill", async (name, _cause, why) => {
  for (const mode of ["ledger", "cron"]) {
    const h = await consoleHarness();
    const fail = () => Promise.reject(Object.assign(new Error("opaque"), { name }));
    const { L } = twoKeepers();
    h.deps.authority = {
      fold: mode === "ledger" ? fail : () => Promise.resolve(foldLedger(L)),
      keeperOf: () => K1,
      invoke: fail,
      outcomes: new SignOutcomes(),
    };
    h.deps.license = fail;
    if (mode === "cron") h.deps.kube = { cronJob: fail, activeJobs: () => Promise.resolve([]) };
    for (const path of ["/", "/runs", "/overview"]) {
      const { status, body } = await h.get(ALICE, path);
      expect(status, path).toBe(200);
      const next = body.match(/data-live="next_run">([^<]+)/)?.[1] ?? "";
      const pill = body.match(/class="license-pill"[^>]*>([^<]+)/)?.[1] ?? "";
      expect(next, mode + " " + path).toContain(why);
      expect(next, mode + " " + path).toContain(mode === "ledger" ? "signed record" : "scan schedule");
      const recoveryStep =
        name === "AccessDenied"
          ? mode === "ledger"
            ? "Check the console role’s read access to the signed record."
            : "Check scan-schedule read permissions for the console role."
          : recovery[_cause][1];
      expect(next, path).toContain(recoveryStep);
      expect(next, path).not.toContain("scan interval in Settings");
      expect(pill, path).toContain(why);
    }
  }
});
it.each(faults)(
  "keeps %s causes local to the live source, including distinct stack and deployment reads",
  async (name, cause, why) => {
    const { VERDICT_GAPS } = await import("./words/verdict.js");
    const { topicReadHtml } = await import("./model/alert-delivery.js");
    const h = await consoleHarness();
    for (const source of ["installStackObservation", "defendDeployment", "installTopics"]) {
      await withDisplayReads(h.deps, "GET", "/install", () => {
        noteDisplayReadFailure(source, Object.assign(new Error("opaque"), { name }));
        expect(OBSERVED_WORDS.stacks_unread.includes(why)).toBe(source === "installStackObservation");
        expect(VERDICT_GAPS.defend_read_failed.includes(why)).toBe(source === "defendDeployment");
        const sns = topicReadHtml({ pager: null, notice: null, at: NOW.toISOString() });
        expect(sns.includes(why)).toBe(source === "installTopics");
        expect(sns).not.toContain("..");
        expect(sns).toContain(". Notice");
        return Promise.resolve(cause);
      });
    }
  },
);

it("never reuses an earlier ledger to authorize a write outside a display observation", async () => {
  const { readFold } = await import("./display-reads.js");
  const h = await consoleHarness();
  const { L } = twoKeepers();
  const state = foldLedger(L);
  const authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  h.deps.authority = authority;
  const ctx = { deps: h.deps, req: { method: "POST" } } as import("./types.js").RequestContext;
  expect(await readFold(ctx)).toBe(state);
  authority.fold = () => Promise.reject(Object.assign(new Error("opaque"), { name: "AccessDenied" }));
  expect(await readFold(ctx)).toBeNull();
  authority.fold = () => Promise.resolve({ ...state, degraded: "unread" as const });
  expect(await readFold(ctx)).toBeNull();
});

it("reports permission refusals during Defend rollout without treating missing records as denied", async () => {
  const h = await consoleHarness();
  const absentStack = Object.assign(new Error("Stack with id wardensec-defend does not exist"), {
    name: "ValidationError",
  });
  const missing = { code: "NoSuchKey" };
  const denied = { code: "AccessDenied" };
  expect(readCauseOf(absentStack)).toBe("missing");
  expect(readCauseOf(missing)).toBe("missing");
  expect(readCauseOf({ ...missing, code: "AccessDenied", name: "NoSuchKey" })).toBe("denied");
  const render = (path: string, waiting: boolean, error: unknown) =>
    withDisplayReads(h.deps, "GET", path, () => {
      noteDisplayReadFailure("deploymentEvidence", absentStack);
      noteDisplayReadFailure("defendHolds", error);
      noteDisplayReadFailure("advisoryStatus", missing);
      return Promise.resolve(
        showDisplayReadFailures(
          `<main id="main"><p data-defend-state="${waiting ? "deploying" : "running"}"></p></main>`,
          path,
        ),
      );
    });
  expect(await render("/defend", true, missing)).not.toContain('aria-label="Read failures"');
  const waiting = await render("/defend", true, denied);
  expect(waiting).toContain('data-notice="info" role="status" aria-label="Read failures"');
  expect(waiting).toContain('data-read-source="defendHolds" data-read-cause="denied"');
  expect(waiting).toContain("Defend holds read was refused.");
  expect(waiting).not.toContain("The console role lacks permission");
  for (const page of [await render("/defend", false, denied), await render("/uninstall", true, denied)]) {
    expect(page).toContain('data-notice="warn" role="status" aria-label="Read failures"');
    expect(page).toContain("The console role lacks permission.");
  }
});

it("treats a confirmed missing first advisory status as not loaded", async () => {
  const h = await consoleHarness([], { empty: true, edge: true });
  h.deps.advisoryStatus = () => Promise.reject(Object.assign(new Error(), { name: "NoSuchKey" }));
  await withDisplayReads(h.deps, "GET", "/vulns", async (deps) => {
    expect(await captureRead("advisoryStatus", NOW, deps.advisoryStatus)).toMatchObject({ kind: "absent" });
    expect(showDisplayReadFailures('<main id="main"></main>', "/vulns")).not.toContain("Read failures");
  });
});

it("omits the missing scan board warning while the console is waiting for its first scan", async () => {
  const h = await consoleHarness();
  await withDisplayReads(h.deps, "GET", "/", () => {
    noteDisplayReadFailure("store.dashboard", { name: "NoSuchKey" });
    expect(
      showDisplayReadFailures('<main id="main"><a class="pill health health-waiting">Waiting</a></main>', "/"),
    ).not.toContain("Read failures");
    expect(showDisplayReadFailures('<main id="main"></main>', "/")).toContain('data-read-cause="missing"');
    return Promise.resolve();
  });
});
