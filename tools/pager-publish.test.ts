import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import { ROOT } from "./policy-docs.js";

function* sources(path: string): Generator<string> {
  for (const entry of readdirSync(join(ROOT, path), { withFileTypes: true })) {
    const next = `${path}/${entry.name}`;
    if (entry.isDirectory() && entry.name !== "__fixtures__") yield* sources(next);
    else if (entry.isFile() && next.endsWith(".ts") && !next.endsWith(".test.ts")) yield next;
  }
}

const sdkTransport = "src/run/pager-publish.ts";

function publishSites(files: Iterable<readonly [string, string]>) {
  const sdk: string[] = [];
  const commands: string[] = [];
  const actions: string[] = [];
  const markers: string[] = [];
  for (const [path, content] of files) {
    const source = ts.createSourceFile(path, content, ts.ScriptTarget.Latest, true);
    function visit(node: ts.Node): void {
      if (
        ts.isImportDeclaration(node) &&
        ts.isStringLiteral(node.moduleSpecifier) &&
        node.moduleSpecifier.text === "@aws-sdk/client-sns"
      ) {
        const clause = node.importClause;
        if (clause && !clause.isTypeOnly) {
          const named = clause.namedBindings;
          if (clause.name || (named && ts.isNamespaceImport(named))) sdk.push(path);
          if (named && ts.isNamedImports(named)) {
            for (const spec of named.elements) {
              const name = (spec.propertyName ?? spec.name).text;
              if (!spec.isTypeOnly && ["PublishCommand", "PublishBatchCommand", "SNS"].includes(name))
                sdk.push(`${path}: ${spec.getText(source)}`);
            }
          }
        }
      }
      if (ts.isStringLiteralLike(node) && node.text === "@aws-sdk/client-sns" && !ts.isImportDeclaration(node.parent))
        sdk.push(`${path}: ${node.parent.getText(source)}`);
      if (
        (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) &&
        ["PublishCommand", "PublishBatchCommand"].includes(node.text) &&
        !ts.isImportSpecifier(node.parent) &&
        !ts.isTypeReferenceNode(node.parent)
      )
        commands.push(`${path}: ${node.parent.getText(source)}`);
      if (ts.isStringLiteralLike(node) && ["Publish", "PublishBatch"].includes(node.text)) {
        const parent = node.parent;
        const site = ts.isCallExpression(parent)
          ? `${parent.expression.getText(source)}(${parent.arguments.map((arg) => arg.getText(source)).join(", ")})`
          : parent.getText(source);
        actions.push(`${path}: ${site}`);
      }
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "pagerSubject")
        markers.push(`${path}: ${node.parent.getText(source)}`);
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  return { sdk: sdk.sort(), commands: commands.sort(), actions: actions.sort(), markers: markers.sort() };
}

const expected = {
  sdk: ['src/install/aws-call.ts: pkg: "@aws-sdk/client-sns"', `${sdkTransport}: PublishCommand`],
  commands: [`${sdkTransport}: new PublishCommand({ ...input, Subject: pagerSubject(input.Subject) })`],
  actions: [
    'src/awslite/svc/sns.ts: client.call("Publish", { Message: message, TopicArn: topic(topicArn), Subject: subject }, struct({ MessageId: req(str({ pattern: /^[\\x21-\\x7e]{1,128}$/ })) }))',
    'src/install/aws-call.ts: action === "Publish"',
    'src/install/uninstall-ports.ts: ["sns", "Publish"]',
    'src/install/uninstall-ports.ts: x.admin.call("sns", "Publish", { TopicArn, Subject: "Warden removal", Message: text }, z.object({ MessageId: z.string().min(1) }), { beforeSend: check })',
    'src/install/uninstall-ports.ts: x.admin.call("sns", "Publish", { TopicArn: topic, Subject: subject.slice(0, 99), Message: lines.join("\\n") }, Any)',
  ],
  markers: [
    "src/awslite/svc/sns.ts: subject = pagerSubject(o.subject)",
    "src/install/aws-call.ts: Subject: pagerSubject(input.Subject)",
    `${sdkTransport}: Subject: pagerSubject(input.Subject)`,
  ],
};

// AWS sends the CloudWatch alarm action in wardensec-gate.yaml and the fixed EventBridge text in wardensec-defend.yaml. Rig templates must match shipped templates byte for byte.
it("keeps SNS publish behind the marked transport entry points", () => {
  function* code(): Generator<readonly [string, string]> {
    for (const path of sources("src")) yield [path, readFileSync(join(ROOT, path), "utf8")];
  }
  expect(publishSites(code())).toEqual(expected);
  // Under load this took 40.2 s. The check parses the full product source to find every publish site.
}, 125_000);

it("rejects a second unmarked publish inside the SDK transport", () => {
  const source = readFileSync(join(ROOT, sdkTransport), "utf8");
  const changed = `${source}
    function sendUnmarked(sns: { send(command: PublishCommand): void }, input: PublishCommandInput) {
      sns.send(new PublishCommand(input));
    }
  `;
  const { commands } = publishSites([[sdkTransport, changed]]);
  expect(commands).not.toEqual(expected.commands);
  expect(commands).toEqual([`${sdkTransport}: new PublishCommand(input)`, ...expected.commands]);
});
