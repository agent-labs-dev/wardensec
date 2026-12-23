import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { INDEX_ID as BUILD_INDEX_ID, buildRunbooks, ROOT, RUNBOOK_ID } from "../../../tools/build-runbooks.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { consolePageHref } from "../html.js";
import { ROUTES } from "../routes/index.js";
import { findingRunbook, RUNBOOK_WORDS } from "../words/runbook.js";
import { K1, Ledger, newKey, run } from "./__fixtures__/authority.js";
import {
  CONSOLE_LINK_PAGES,
  CONSOLE_LINK_PATHS,
  INDEX_ID,
  inline,
  markdownHtml,
  RUNBOOK_ID_PATTERN,
  RunbookBook,
  runbookPath,
  runbooksFromFile,
} from "./runbook.js";

// /runbooks/<id> renders the runbooks the image embeds, for a keeper and for a reader, from one file read inside /app.
// The reader draws a small Markdown subset and escapes every character before it is markup; a link opens a runbook of
// the book or a plain https address and nothing else.

const has = (id: string) => ["R-01", "R-02", "index"].includes(id);
const book = (pages: Record<string, string>): RunbookBook => ({
  v: 1,
  sha256: "a".repeat(64),
  pages: Object.entries(pages).map(([id, markdown]) => ({
    id,
    title: /^# (.+)$/m.exec(markdown)?.[1] ?? id,
    markdown,
  })),
});
const text = (h: string) => h.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

describe("the Markdown reader", () => {
  it("escapes every character of the text before it is markup", () => {
    const out = markdownHtml('<script>alert(1)</script> & "q" <img src=x onerror=1>', has);
    expect(out).toBe("<p>&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;q&quot; &lt;img src=x onerror=1&gt;</p>");
    expect(markdownHtml("# <b>x</b>", has)).toBe("<h1>&lt;b&gt;x&lt;/b&gt;</h1>");
    expect(markdownHtml("```\n<script>x</script>\n```", has)).toBe(
      "<pre><code>&lt;script&gt;x&lt;/script&gt;</code></pre>",
    );
    expect(markdownHtml("`<i>`", has)).toBe("<p><code>&lt;i&gt;</code></p>");
  });

  it("draws headings, paragraphs, lists with their continuation lines, quotes and fenced code", () => {
    const md = [
      "# Title",
      "",
      "## Steps",
      "first line",
      "second line",
      "",
      "1. one",
      "   continued",
      "2. two",
      "",
      "- a",
      "- b",
      "",
      "> quoted",
      "> twice",
      "",
      "```sh",
      "kubectl get pods",
      "```",
    ].join("\n");
    expect(markdownHtml(md, has)).toBe(
      '<h1>Title</h1><h2>Steps</h2><p>first line second line</p><ol><li>one continued</li><li>two</li></ol><ul><li>a</li><li>b</li></ul><blockquote><p>quoted twice</p></blockquote><div class="command-snippet"><span class="terminal-command"><span class="muted">Runs on the setup machine with read access to the selected Kubernetes cluster.<!--warden:command-caption--></span></span>\n<pre class="panel-head"><code class="mono">kubectl get pods</code> <button type="button" data-copy>Copy</button></pre></div>',
    );
  });

  it("moves copy actions out of the sentence and keeps the command alone in its code block", () => {
    const html = markdownHtml("Run `warden verify --defend` to check the active actions.", has);
    expect(html).toContain(
      '<pre class="panel-head"><code class="mono">warden verify --defend</code> <button type="button" data-copy>Copy</button></pre>',
    );
    expect(html).not.toMatch(/<p>[^<]*<div|Run <span class="terminal-command">/);
    expect(html).toContain("<p>Run the command below to check the active actions.</p>");
    const pair = markdownHtml("Run `warden verify --defend` and `warden defend undo --print`.", has);
    expect(pair).toContain("<p>Run command 1 and command 2.</p>");
    expect(pair.match(/<pre class="panel-head">/g)).toHaveLength(2);
    expect(pair).toContain("WARDEN_ACT12");
  });

  it("draws a table with its heading as each cell's label, and keeps a pipe inside a code span in its cell", () => {
    const md = "| Code | Fix |\n|---|---|\n| `A\\|B` | do **this** |\n| [`R-01`](R-01.md) | x |";
    const out = markdownHtml(md, has);
    expect(out).toContain("<thead><tr><th>Code</th><th>Fix</th></tr></thead>");
    expect(out).toContain(
      '<td data-label="Code"><code>A|B</code></td><td data-label="Fix">do <strong>this</strong></td>',
    );
    expect(out).toContain('<a href="/runbooks/R-01"><code>R-01</code></a>');
  });

  it("links a runbook of the book, README as the index, and https; every other target is only its text", () => {
    expect(inline("[x](R-02.md)", has)).toBe('<a href="/runbooks/R-02">x</a>');
    expect(inline("[x](README.md)", has)).toBe('<a href="/runbooks/index">x</a>');
    expect(inline("[x](https://example.com/a/b)", has)).toBe(
      '<a href="https://example.com/a/b" rel="noopener noreferrer">x</a>',
    );
    for (const bad of [
      "R-99.md",
      "javascript:alert(1)",
      "http://example.com/",
      "//example.com/",
      "https://u:p@example.com/",
      "https://example.com/?q=1",
      'https://example.com/a"onmouseover="1',
      "../etc/passwd.md",
      "data:text/html,x",
    ]) {
      const out = inline(`[label](${bad})`, has);
      expect(out, bad).toMatch(/^label/);
      expect(out, bad).not.toContain("<a");
      expect(out, bad).not.toContain("href");
    }
  });

  it("links only pages the console serves: each is a rail entry or a tab whose address answers a GET route", () => {
    expect(CONSOLE_LINK_PATHS).toHaveLength(CONSOLE_LINK_PAGES.length);
    for (const [i, key] of CONSOLE_LINK_PAGES.entries()) {
      const path = CONSOLE_LINK_PATHS[i] as string;
      expect(consolePageHref(key), key).toBe(path);
      expect(
        ROUTES.some((r) => r.method === "GET" && r.pattern.test(path)),
        `${key}: GET ${path}`,
      ).toBe(true);
    }
    expect(CONSOLE_LINK_PATHS).toContain("/");
    expect(CONSOLE_LINK_PATHS).toContain("/posture");
  });

  it("links a page of this console, with or without an anchor, from a closed list only", () => {
    expect(inline("[x](/settings#people)", has)).toBe('<a href="/settings#people">x</a>');
    expect(inline("[x](/install)", has)).toBe('<a href="/install">x</a>');
    expect(inline("[x](/settings#s-allowlists-dormant_by_design)", has)).toContain("href=");
    // Each page links at the rail's own address, not at its key: Now is "/", Risks "/posture".
    for (const path of CONSOLE_LINK_PATHS) expect(inline(`[x](${path})`, has), path).toContain(`href="${path}"`);
    for (const bad of ["/now", "/risks"]) expect(inline(`[x](${bad})`, has), bad).not.toContain("href");
    for (const bad of [
      "/admin",
      "/settings/",
      "/settings?x=1",
      "/settings#Bad",
      "/settings#",
      "/runbooks/R-01",
      "//settings",
      '/settings#a"onmouseover="1',
      `/install#${"a".repeat(80)}`,
    ]) {
      const out = inline(`[label](${bad})`, has);
      expect(out, bad).toMatch(/^label/);
      expect(out, bad).not.toContain("href");
    }
  });

  it("folds the three exact details lines and draws any other angle-bracket text as text", () => {
    const out = markdownHtml(
      "Before.\n<details>\n<summary>Expert commands</summary>\n\n```\naws s3 ls\n```\n\n- one\n</details>\nAfter.",
      has,
    );
    expect(out).toBe(
      '<p>Before.</p><details><summary>Expert commands</summary><div class="command-snippet"><span class="terminal-command"><span class="muted">Runs on the setup machine with read access to the named AWS resource.<!--warden:command-caption--></span></span>\n<pre class="panel-head"><code class="mono">aws s3 ls</code> <button type="button" data-copy>Copy</button></pre></div><ul><li>one</li></ul></details><p>After.</p>',
    );
    const text = markdownHtml("<details>\n<summary><b>x</b></summary>\ny\n</details>", has);
    expect(text).not.toContain("<details>");
    expect(text).not.toContain("<b>");
    // No summary, or no closing line: plain text, never a dangling element.
    expect(markdownHtml("<details>\nno summary\n</details>", has)).not.toContain("<details>");
    expect(markdownHtml("<details>\n<summary>s</summary>\nnever closed", has)).not.toContain("<details>");
    expect(markdownHtml("<details onclick=1>\n<summary>s</summary>\n</details>", has)).not.toContain("<details");
    expect(markdownHtml("<details>\n<summary><script>x</script></summary>\n</details>", has)).not.toContain("<script");
  });

  it("stops at a link inside a link and at an unclosed code span or bold, as text", () => {
    expect(inline("[a [b](R-01.md)](R-02.md)", has)).toContain("a [b");
    expect(inline("a `unclosed", has)).toBe("a `unclosed");
    expect(inline("**unclosed", has)).toBe("**unclosed");
  });
});

describe("the book file", () => {
  const write = (v: unknown) => {
    const p = join(makeTempDir("wd-book-"), "runbooks.json");
    writeFileSync(p, typeof v === "string" ? v : JSON.stringify(v));
    return p;
  };

  it("is read once, strictly; a missing file, bad JSON or a different shape is null", () => {
    const good = book({ index: "# Runbooks", "R-01": "# One" });
    expect(runbooksFromFile(write(good))()?.pages).toHaveLength(2);
    expect(runbooksFromFile(join(tmpdir(), "no-such-runbooks.json"))()).toBeNull();
    expect(runbooksFromFile(write("{not json"))()).toBeNull();
    expect(runbooksFromFile(write({ ...good, extra: 1 }))()).toBeNull();
    expect(runbooksFromFile(write({ ...good, pages: [{ id: "../x", title: "t", markdown: "" }] }))()).toBeNull();
    const p = write(good);
    const read = runbooksFromFile(p);
    const first = read();
    writeFileSync(p, "changed");
    expect(read()).toBe(first);
  });

  it("agrees with the build step on what an id is, and takes the book that step writes", () => {
    expect(RUNBOOK_ID_PATTERN.source).toBe(RUNBOOK_ID.source);
    expect(INDEX_ID).toBe(BUILD_INDEX_ID);
    expect(RunbookBook.safeParse(buildRunbooks(join(ROOT, "runbooks"))).success).toBe(true);
  });

  it("gives a path only to an id the route would take", () => {
    expect(runbookPath("R-01")).toBe("/runbooks/R-01");
    expect(runbookPath("SELF-revoke")).toBe("/runbooks/SELF-revoke");
    for (const bad of ["", "../x", "a/b", "a.b", "R 1", "x".repeat(65)]) expect(runbookPath(bad), bad).toBeNull();
  });
});

describe("GET /runbooks and /runbooks/<id>", () => {
  const pages = {
    index: "# Runbooks\n\n| [`R-01`](R-01.md) | first |\n",
    "R-01": "# R-01 — First <thing>\n\nSee [the second](R-02.md) and [a gone one](R-77.md).\n",
    "R-02": "# R-02 — Second\n\nBack to [the index](README.md).\n",
  };

  async function world(b: RunbookBook | null | "absent") {
    const h = await consoleHarness();
    if (b !== "absent") h.deps.runbooks = () => b;
    return h;
  }

  it("serves the index and a page to an approver and to a reader, with the page's title and a way back", async () => {
    const h = await world(book(pages));
    for (const who of [ALICE, VIEWER]) {
      const idx = await h.get(who, "/runbooks");
      expect(idx.status, who).toBe(200);
      expect(idx.body).toContain("<title>Runbooks · Warden AI</title>");
      expect(idx.body).toContain('<a href="/runbooks/R-01"><code>R-01</code></a>');
      const one = await h.get(who, "/runbooks/R-01");
      expect(one.status).toBe(200);
      expect(one.body).toContain("<title>R-01 — First &lt;thing&gt; · Warden AI</title>");
      expect(one.body).toContain("<h1>R-01 — First &lt;thing&gt;</h1>");
      expect(one.body).toContain('<a href="/runbooks/R-02">the second</a>');
      expect(one.body).not.toContain("R-77.md");
      expect(one.body).toContain('<a href="/runbooks">All runbooks</a>');
    }
    expect((await h.get(ALICE, "/runbooks/index")).body).toContain('<a href="/runbooks/R-01">');
    expect((await h.get(ALICE, "/runbooks/R-02")).body).toContain('<a href="/runbooks/index">the index</a>');
  });

  it("says plainly when a runbook is not in the book, and for an id the route cannot take", async () => {
    const h = await world(book(pages));
    const none = await h.get(ALICE, "/runbooks/R-99");
    expect(none.status).toBe(404);
    expect(text(none.body)).toContain("No such runbook");
    expect(none.body).toContain('href="/runbooks"');
    expect((await h.get(ALICE, "/runbooks/a.b")).status).toBe(404);
    expect((await h.get(ALICE, `/runbooks/${"x".repeat(65)}`)).status).toBe(404);
    expect((await h.get(ALICE, "/runbooks/R-01/extra")).status).toBe(404);
  });

  it("says the runbooks are not in this build when the file is absent or unreadable, and never an empty list", async () => {
    for (const w of [await world("absent"), await world(null)]) {
      for (const path of ["/runbooks", "/runbooks/R-01"]) {
        const res = await w.get(ALICE, path);
        expect(res.status, path).toBe(503);
        expect(text(res.body), path).toContain("Runbooks are not in this build");
      }
    }
  });

  it("draws no markup from the text of a page", async () => {
    const h = await world(
      book({ index: "# Runbooks", "R-01": '# x\n\n<script>alert(1)</script> <img src=x onerror="1">' }),
    );
    const res = await h.get(ALICE, "/runbooks/R-01");
    const main = res.body.slice(res.body.indexOf("<article"), res.body.indexOf("</article>"));
    expect(main).not.toContain("<script");
    expect(main).not.toContain("<img");
    expect(main).toContain("&lt;script&gt;");
  });
});

describe("this repository's runbooks", () => {
  const real = buildRunbooks(join(ROOT, "runbooks"));
  const ids = new Set(real.pages.map((p) => p.id));

  it("render whole: no raw tag survives, and every link into the book opens a page", () => {
    for (const p of real.pages) {
      const out = markdownHtml(p.markdown, (x) => ids.has(x));
      expect(out, p.id).not.toMatch(/<(script|img|iframe|style|svg|object|embed|form|input)\b/i);
      for (const m of out.matchAll(/href="\/runbooks\/([^"]+)"/g))
        expect(ids.has(m[1] ?? ""), `${p.id} -> ${m[1]}`).toBe(true);
    }
  });

  it("uses the ledger's configured wait in both recovery runbooks", async () => {
    const h = await consoleHarness();
    h.deps.runbooks = () => ({ ...real, pages: [...real.pages] });
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)]);
    h.clock.now = new Date(ledger.t);
    h.deps.authority = {
      fold: () => Promise.resolve({ ...run(ledger), recovery_lock_days: 16 }),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    for (const id of ["index", "R-lost-key"]) {
      const response = await h.get(VIEWER, `/runbooks/${id}`);
      expect(response.status, id).toBe(200);
      expect(response.body, id).toContain("The recorded wait for a recovery claim is 16 days.");
    }
  });

  it("does not turn a failed ledger read into a configured recovery wait", async () => {
    const h = await consoleHarness();
    h.deps.runbooks = () => ({ ...real, pages: [...real.pages] });
    const result = await h.get(VIEWER, "/runbooks/R-lost-key");
    expect(result.status).toBe(200);
    expect(result.body).toContain("The recorded wait for a recovery claim could not be read.");
    expect(result.body).not.toContain("{{PASSKEY_RECOVERY}}");
  });

  it("serve through the console, the index linking every runbook the index file names", async () => {
    const h = await consoleHarness();
    h.deps.runbooks = () => ({ ...real, pages: [...real.pages] });
    const idx = await h.get(ALICE, "/runbooks");
    expect(idx.status).toBe(200);
    for (const id of ["R-01", "R-16", "SELF-revoke"]) expect(idx.body, id).toContain(`href="/runbooks/${id}"`);
    const one = await h.get(ALICE, "/runbooks/R-01");
    expect(one.status).toBe(200);
    expect(text(one.body)).toContain("R-01");
  });
});

it("opens the named remedy", async () => {
  const h = await consoleHarness();
  const shipped = RunbookBook.parse(buildRunbooks(join(ROOT, "runbooks")));
  h.deps.runbooks = () => shipped;
  const secret = await h.get(VIEWER, "/runbooks/R-secret-reads");
  expect(secret.status).toBe(200);
  expect(secret.body).toMatch(/<h1>V-018[^<]*<\/h1><p>[^<]*GetSecretValue/);
  const registry = await h.get(VIEWER, "/runbooks/R-registry-provenance");
  expect(registry.status).toBe(200);
  expect(registry.body).toContain("Registry access and image provenance");
  expect(registry.body).toContain("verified digest");
  const stoppedPath = RUNBOOK_WORDS.stopped.href.split("#")[0] ?? "";
  const stopped = await h.get(VIEWER, stoppedPath);
  expect(stopped.status).toBe(200);
  expect(stopped.body).toContain('<h2 id="run-stopped">RUN_STOPPED</h2>');
  expect(stopped.body).toContain('href="/runs">Runs</a>');
  expect((await h.get(VIEWER, "/runs")).status).toBe(200);
  const ledger = await h.get(VIEWER, RUNBOOK_WORDS.defend_ledger.href);
  expect(ledger.status).toBe(200);
  expect(ledger.body).toContain("the Defend undo ledger does not verify");
}, 60_000);

it("a finding can only reach R-14 through the completeness rule", () => {
  expect(findingRunbook("V-025", "R-14")).toBe("R-14");
  expect(findingRunbook("V-018", "R-14")).toBe("R-secret-reads");
  expect(findingRunbook("V-023", "R-14")).toBe("R-registry-provenance");
});

describe("command access and prose", () => {
  const controls = (line: string) => markdownHtml(`\`\`\`sh\n${line}\n\`\`\``, has);
  const writes = [
    ...[
      "delete-role",
      "create-policy",
      "update-stack",
      "put-record",
      "start-task",
      "stop-task",
      "tag-resource",
      "attach-role-policy",
      "terminate-instances",
      "reboot-instances",
      "run-instances",
      "associate-address",
      "unlisted-operation",
    ].map((op) => `aws example ${op} --target example`),
    "aws s3 rm s3://example/ --recursive",
    "aws s3 rb s3://example",
    "aws ecr batch-delete-image --repository-name demo",
    "aws iam generate-credential-report --output text",
    "aws ec2 modify-instance-attribute --instance-id demo",
    "kubectl config set-context example",
    "kubectl cp a b",
    "kubectl auth reconcile -f example",
    "helm rollback example 1",
    "aws sts assume-role --role-arn example",
    "aws s3 cp s3://example/a local",
    "aws s3 cp s3://example/a s3://example/b",
    "aws s3 cp - s3://example/a",
    "aws s3 cp s3://example/a - > file",
    "aws s3 cp s3://example/a - | aws s3 cp - s3://example/b",
    "kubectl config use-context other",
    "aws lambda invoke --function-name example file",
    "aws ssm send-command --document-name example",
    "aws sns publish --message example",
    "aws kms schedule-key-deletion --key-id demo",
    ...["cp", "mv", "sync"].map((op) => `aws s3 ${op} source target`),
    ...[
      "rollout restart",
      "cordon",
      "drain",
      "label",
      "taint",
      "exec",
      "run",
      "create job",
      "set image",
      "delete",
      "patch",
      "unknown",
    ].map((op) => `kubectl -n wardensec ${op} example`),
    ...["install", "upgrade", "uninstall", "unknown"].map((op) => `helm ${op} example`),
  ];
  it.each(writes)("fails closed to write access for %s", (command) => {
    for (const html of [controls(command), inline(`Run \`${command}\` now.`, has)]) {
      expect(html).toContain("data-copy");
      expect(html).toContain("Danger.");
      expect(html).toContain(
        command.startsWith("aws ") ? "AWS administrator session" : "administrator of the selected Kubernetes cluster",
      );
      expect(html).not.toContain("read access");
    }
  });
  it.each([
    "aws iam generate-service-last-accessed-details --arn example",
    "aws cloudformation detect-stack-drift --stack-name example",
    "aws s3 cp s3://example/a -",
    'aws s3 cp "s3://$B/$P/notify/delivery.json" - | jq ' + "'.targets'",
    "aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=<StopLogging|UpdateTrail>",
    "aws logs filter-log-events --filter-pattern '{ a || b; c && d }'",
    'aws logs filter-log-events --filter-pattern "a | b; c && d"',
    "aws s3 ls",
    "aws iam list-users",
    "aws ec2 describe-instances",
    "aws sts get-caller-identity",
    "kubectl -n wardensec get pods",
    "helm list",
  ])("keeps inspected reads read-only for %s", (command) => {
    expect(controls(command)).toContain("read access");
    expect(controls(command)).not.toContain("Danger.");
  });
  it.each([
    "X=1 aws s3 rm s3://example/a",
    "AWS_PROFILE=prod aws ec2 terminate-instances --instance-ids example",
    "KUBECONFIG=k kubectl delete ns example",
    "do aws s3 rb s3://example",
    "do kubectl delete ns example",
    "for x in a; do aws s3 rb s3://example; done",
    "aws s3 ls `aws s3 rb s3://example`",
    "cat <(aws s3 rm s3://example/a)",
    "aws s3 ls & aws s3 rb s3://example --force",
    "aws s3 ls && aws s3 rb s3://example",
    "aws s3 ls || aws s3 rb s3://example",
    "aws s3 ls; aws s3 rb s3://example",
    "aws s3 ls && kubectl delete ns example",
    "aws s3 ls | helm uninstall example",
    "aws s3 ls > target",
    "aws s3 ls $(aws s3 rm s3://example)",
    'aws s3 ls "$(kubectl delete ns example)"',
    "eksctl delete cluster example",
    "eksctl create iamserviceaccount --approve",
    "curl -X DELETE https://example.test",
    "docker push example",
    "sudo aws s3 rm s3://example/a",
    "sudo kubectl delete pod demo",
    "cat x | kubectl apply -f -",
    "cat x | docker push example",
    "cat x | strange-tool write",
    "aws s3 ls | curl -X POST https://example.test",
    "NS=example\ndocker push example",
    "aws s3 ls |\n kubectl apply -f -",
  ])("requires an administrator across the entire instruction %s", (command) => {
    const block = controls(command);
    expect(block).toContain("Danger.");
    expect(block).toMatch(/administrator/);
    expect(block).not.toContain("as the local operator");
    if (command.includes("kubectl")) expect(block).toContain("administrator of the selected Kubernetes cluster");
  });
  it("honors a trailing write marker even on a known read and across a script", () => {
    for (const html of [
      controls("# WRITES in this context\nkubectl get pods"),
      controls("NS=wardensec\n# WRITES in this context\nkubectl get pods"),
      controls("kubectl get pods # WRITES under the local wrapper"),
      controls("NS=wardensec\nkubectl -n $NS create job example"),
      controls("NS=wardensec\nhelm upgrade demo chart"),
    ]) {
      expect(html).toContain("Danger.");
      expect(html).toContain("administrator of the selected Kubernetes cluster");
    }
  });
  it.each([
    "kubectl auth can-i",
    "aws iam get-role-policy",
    "aws iam list-attached-role-policies",
    "aws iam list-attached-user-policies",
    "aws iam list-groups-for-user",
    "aws iam list-user-tags",
    "aws iam list-user-policies",
    "aws logs filter-log-events",
    "aws eks describe-pod-identity-association",
    "aws events describe-rule",
    "aws eks list-associated-access-policies",
  ])("does not offer to copy the incomplete reference %s", (command) => {
    const html = inline(`The operation \`${command}\` is mentioned here.`, has);
    expect(html).toContain(command);
    expect(html).not.toMatch(/data-copy|terminal-command|Danger/);
  });
});

it("renders the shared retention instruction once with the administrator identity", async () => {
  const { REINSTALL_RETENTION } = await import("../../model/recovery-words.js");
  const html = markdownHtml(REINSTALL_RETENTION, has);
  expect(html.match(/data-copy>/g)).toHaveLength(1);
  expect(html).toContain("AWS administrator session");
  expect(html).toContain('<code class="mono">warden footprint --after-uninstall</code>');
  expect(html).not.toContain("Danger.");
});
