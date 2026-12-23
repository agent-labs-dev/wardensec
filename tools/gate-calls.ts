import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { trustPathBuild } from "./build-lambda.js";
import { awsliteTable } from "./handler-actions.js";
import { ROOT } from "./policy-docs.js";

// Every AWS call the install gate's code can make, read from the code of the zip the gate ships, not from a list
// somebody keeps. The gate talks to AWS only through src/awslite, never the AWS SDK, in four shapes, and each is read
// here:
//   1. a typed client method (cloudFormationClient(...).createChangeSet): the operations its service file names
//      (tools/handler-actions.ts awsliteTable);
//   2. an S3 client method (src/awslite/s3.ts), through S3_METHOD_ACTIONS;
//   3. a raw `client.call("Operation", ...)` on a jsonClient / queryClient, whose service is the one its factory names;
//   4. a hand-signed S3 request (`sign(...)` with service "s3"), whose operations are the literals beside it.
// A call this file cannot read is an issue, never a silent skip: the test fails on it.

/** One call site and the IAM action it needs. */
export interface GateCall {
  measurementSession?: boolean;
  file: string;
  line: number;
  action: string;
}

export interface GateCalls {
  /** Every call site, one entry per action it needs. */
  calls: GateCall[];
  /** Call sites this reader could not turn into an action. */
  issues: string[];
  /** The files of the gate zip, as the build lists them. */
  files: string[];
}

/** Service name as the factory writes it to the IAM service prefix, where they differ. */
const SIGNING_TO_IAM: Readonly<Record<string, string>> = Object.freeze({ monitoring: "cloudwatch" });

/**
 * Operations whose IAM action is not the operation's name: the API name on the left, the action on the right. This is
 * the whole of the mapping's exceptions; every other operation is `<service>:<Operation>`.
 */
export const ACTION_EXCEPTIONS: Readonly<Record<string, string>> = Object.freeze({
  "lambda:Invoke": "lambda:InvokeFunction",
  "s3:ListObjectVersions": "s3:ListBucketVersions",
  "s3:ListObjects": "s3:ListBucket",
  "s3:ListObjectsV2": "s3:ListBucket",
  "s3:GetObjectAttributes": "s3:GetObject",
  "s3:HeadObject": "s3:GetObject",
});

/** Operations that need no permission at all, so no role is asked for them. */
export const NO_PERMISSION: ReadonlySet<string> = new Set(["sts:GetCallerIdentity"]);

/**
 * The S3 client's methods (src/awslite/s3.ts) and what each asks of IAM. A read of a version (a getObject with a
 * versionId) also needs s3:GetObjectVersion; the method does not say which it will be at the call site, so both are
 * named, and a role that serves a pinned read holds both.
 */
export const S3_METHOD_ACTIONS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  listObjectVersions: ["s3:ListBucketVersions"],
  listAllVersions: ["s3:ListBucketVersions"],
  versionsOfKey: ["s3:ListBucketVersions"],
  listObjects: ["s3:ListBucket"],
  getObject: ["s3:GetObject"],
  getObjectAttributes: ["s3:GetObject"],
  objectLockEnabled: ["s3:GetBucketObjectLockConfiguration"],
  putUninstallProgress: ["s3:PutObject"],
  putGenesis: ["s3:PutObject"],
  putObjectIfAbsent: ["s3:PutObject"],
  putObjectIfMatch: ["s3:PutObject"],
});

/**
 * Calls in the gate zip's files that the gate never reaches, read as written and held by the test beside this file.
 * src/notary/store.ts takes a Logs client as an optional fourth argument for the run ledger; only the notary's own
 * handler passes one (src/notary/handler.ts), and the gate's two awsStore callers pass three.
 */
export const NOT_REACHED: readonly { file: string; owner: string; reason: string }[] = Object.freeze([
  {
    file: "src/notary/store.ts",
    owner: "LogsClient",
    reason:
      "the run ledger's Logs client is passed by the ledger writer's handler only; the install service's awsStore callers omit it",
  },
]);

/**
 * The gate roles that run a file's code, by logical id in wardensec-gate.yaml. A call must be granted to at least one
 * of them; a file that more than one function runs names them all. The head is the default: its wiring, its recovery,
 * its reads and its deploy window.
 */
export function rolesFor(file: string): readonly string[] {
  if (file.startsWith("src/gate/kube/")) return ["HandsRole"];
  if (file === "src/gate/retire/kube.ts") return ["RetireKubeRole"];
  if (
    file === "src/install/ecs-removal-settlement.ts" ||
    file === "src/install/ecs-retry-fence.ts" ||
    file === "src/gate/retire/aws.ts" ||
    file === "src/gate/retire/uninstall.ts" ||
    file === "src/awslite/s3-retirement.ts" ||
    file === "src/notary/genesis-claim.ts"
  )
    return ["RetireRole"];
  if (file.startsWith("src/gate/retire/")) return ["RetireRole", "RetireKubeRole"];
  if (file === "src/gate/handler.ts") return ["GateRole", "HandsRole", "RetireRole", "RetireKubeRole"];
  return ["GateRole"];
}

const slash = (p: string): string => p.replaceAll("\\", "/");
const AWSLITE_SVC = "src/awslite/svc/";
const AWSLITE_S3 = "src/awslite/s3.ts";
const RAW_CLIENTS = new Set(["src/awslite/json.ts", "src/awslite/query.ts", "src/awslite/restjson.ts"]);
const SERVICE_OF_FACTORY = /\b(?:clientOptions|partitionEndpoint|regionalEndpoint)\(\s*"([a-z0-9-]+)"/;

const iamAction = (service: string, operation: string): string => {
  const prefix = SIGNING_TO_IAM[service] ?? service;
  return ACTION_EXCEPTIONS[`${prefix}:${operation}`] ?? `${prefix}:${operation}`;
};

function program(files: readonly string[], root: string): ts.Program {
  const path = join(root, "tsconfig.json");
  const parsed = ts.parseConfigFileTextToJson(path, readFileSync(path, "utf8"));
  const config = ts.parseJsonConfigFileContent(parsed.config, ts.sys, root);
  return ts.createProgram(
    files.map((f) => join(root, f)),
    { ...config.options, noEmit: true },
  );
}

/** Read the gate zip's own source: the files the trust-path build lists, and every AWS call among them. */
export function readGateCalls(root = ROOT): GateCalls {
  const files = trustPathBuild("gate", root)
    .inputs.map(slash)
    .filter((f) => f.startsWith("src/") && f.endsWith(".ts"));
  const prog = program(files, root);
  const checker = prog.getTypeChecker();
  const sources = prog.getSourceFiles().filter((f) => !f.isDeclarationFile);
  const rel = (f: ts.SourceFile): string => slash(relative(root, f.fileName));
  const inGate = new Set(files);
  // Six service files (CloudFormation, Cognito, Secrets Manager, Account, SNS, Logs) name their service in the factory
  // beside the client, not in a SERVICE constant, so the reader takes it from there.
  const lite = awsliteTable(
    sources.filter((f) => rel(f).startsWith(AWSLITE_SVC)),
    (f) => SERVICE_OF_FACTORY.exec(f.text)?.[1] ?? null,
  );

  const calls: GateCall[] = [];
  const issues: string[] = [];
  const add = (file: string, line: number, action: string, measurementSession = false): void => {
    if (!NO_PERMISSION.has(action)) calls.push({ file, line, action, measurementSession });
  };

  for (const file of sources) {
    const where = rel(file);
    if (!inGate.has(where) || where.startsWith("src/awslite/")) continue;
    const lineOf = (n: ts.Node): number => file.getLineAndCharacterOfPosition(n.getStart()).line + 1;
    // The nearest enclosing top-level declaration's text: where a client's factory and its calls sit together.
    const topLevel = (n: ts.Node): ts.Node => {
      let cur: ts.Node = n;
      while (cur.parent !== undefined && cur.parent !== file) cur = cur.parent;
      return cur;
    };
    const serviceOfReceiver = (receiver: ts.Expression): string | null => {
      const symbol = ts.isIdentifier(receiver) ? checker.getSymbolAtLocation(receiver) : undefined;
      for (const d of symbol?.declarations ?? []) {
        if (ts.isVariableDeclaration(d) && d.initializer !== undefined) {
          const m = SERVICE_OF_FACTORY.exec(d.initializer.getText());
          if (m !== null) return m[1] as string;
        }
      }
      const m = SERVICE_OF_FACTORY.exec(topLevel(receiver).getText());
      return m === null ? null : (m[1] as string);
    };

    const walk = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const name = node.expression.name.text;
        const prop = checker.getTypeAtLocation(node.expression.expression).getProperty(name);
        const decl = prop?.declarations?.[0];
        const declFile = decl === undefined ? "" : rel(decl.getSourceFile());
        if (decl !== undefined && declFile.startsWith(AWSLITE_SVC)) {
          const owner = ts.isInterfaceDeclaration(decl.parent) ? decl.parent.name.text : "";
          const key = `${owner}.${name}`;
          const actions = lite.table.get(key);
          const why = lite.unreadable.get(key);
          // Only a client's methods are calls; a service options' `credentials()` is not.
          if (!owner.endsWith("Client") || NOT_REACHED.some((n) => n.file === where && n.owner === owner)) {
            // not a call to AWS, or one the gate's wiring never reaches
          } else if (actions === undefined) {
            issues.push(`${where}:${lineOf(node)}: ${key} ${why ?? "is not a method this reader could read"}`);
          } else {
            const receiver = node.expression.expression.getText(file);
            const receiverDecls = checker.getSymbolAtLocation(node.expression.expression)?.declarations ?? [];
            const boundReader = receiverDecls.some((decl) => {
              const variable = ts.isBindingElement(decl) ? decl.parent.parent : decl;
              return ts.isVariableDeclaration(variable) && variable.initializer?.getText(file) === "await reader()";
            });
            const measurementSession =
              (where === "src/gate/head-wiring.ts" && (boundReader || receiver.startsWith("(await reader())."))) ||
              (where === "src/gate/deployment-access.ts" && receiver === "iam") ||
              (where === "src/gate/value-reads.ts" && receiver === "p.ec2");
            for (const a of actions) add(where, lineOf(node), ACTION_EXCEPTIONS[a] ?? a, measurementSession);
          }
        } else if (decl !== undefined && [AWSLITE_S3, "src/awslite/s3-retirement.ts"].includes(declFile)) {
          const actions = S3_METHOD_ACTIONS[name];
          if (actions === undefined)
            issues.push(`${where}:${lineOf(node)}: S3Client.${name} is not in S3_METHOD_ACTIONS`);
          else for (const a of actions) add(where, lineOf(node), a);
        } else if (decl !== undefined && RAW_CLIENTS.has(declFile) && name === "call") {
          const op = node.arguments[0];
          const service = serviceOfReceiver(node.expression.expression);
          if (op === undefined || !ts.isStringLiteral(op)) {
            issues.push(`${where}:${lineOf(node)}: a raw .call() whose operation is not a string literal`);
          } else if (service === null) {
            issues.push(`${where}:${lineOf(node)}: a raw .call("${op.text}") whose service this reader could not find`);
          } else add(where, lineOf(node), iamAction(service, op.text));
        }
      }
      // A hand-signed S3 request: the operations are the literals the same declaration passes to its sender, or names
      // in the error it raises.
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "sign") {
        const text = node.getText();
        if (/service:\s*"s3"/.test(text)) {
          const top = topLevel(node).getText();
          const ops = new Set<string>();
          for (const m of top.matchAll(/\bsend\(\s*"([A-Z][A-Za-z0-9]+)"/g)) ops.add(m[1] as string);
          for (const m of top.matchAll(/new AwsError\(\s*"s3",\s*"([A-Z][A-Za-z0-9]+)"/g)) ops.add(m[1] as string);
          if (ops.size === 0)
            issues.push(`${where}:${lineOf(node)}: a hand-signed S3 request whose operation is not named`);
          // DeleteObject with a versionId in the query is the version delete, its own action.
          for (const op of ops) {
            const versioned = op === "DeleteObject" && /"versionId"/.test(text);
            add(where, lineOf(node), versioned ? "s3:DeleteObjectVersion" : iamAction("s3", op));
          }
        } else if (!/service:\s*"(sts|eks)"/.test(text)) {
          issues.push(`${where}:${lineOf(node)}: a hand-signed request this reader does not know`);
        }
      }
      ts.forEachChild(node, walk);
    };
    walk(file);
  }

  const seen = new Set<string>();
  const unique = calls.filter((c) => {
    const k = `${c.file}:${c.line}:${c.action}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { calls: unique, issues: [...new Set(issues)].sort(), files: [...inGate].sort() };
}
