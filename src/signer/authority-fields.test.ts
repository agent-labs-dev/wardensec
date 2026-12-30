import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import { KIND_CLASSES } from "../authority/kernel/body.js";
import { type KindWords, WARRANT_DATA } from "../authority/kernel/describe.js";
import { MAX_SETTING_BYTES } from "../authority/kernel/genesiscarry.js";
import { TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import { POLICY_KEYS } from "../authority/kernel/policykeys.js";

import {
  alertDraftCases,
  CASE_DRAFT_CASES,
  DEFEND_DRAFT_CASES,
  EMBER_DRAFT_KINDS,
  FINDING_DRAFT_KINDS,
  HARDEN_POLICY_DRAFT_KIND,
  LICENCE_DRAFT_KIND,
  PENDING_DRAFT_KINDS,
  PEOPLE_DRAFT_CASES,
  RELEASE_DRAFT_CASES,
  SPARE_DRAFT_PAGES,
  SUPPRESSION_DRAFT_CASES,
  TEACH_DRAFT_KIND,
} from "./__fixtures__/draft-form-cases.js";
import { DRAFT_PRODUCER_REGISTRY } from "./__fixtures__/draft-producer-registry.js";
import { draftProducers } from "./__fixtures__/draft-producers.js";
import { FULLY_LINKED_PRODUCER_FILES, VERIFIED_DRAFT_CASES } from "./__fixtures__/draft-runtime-cases.js";

const kernel = "src/authority/kernel";
const sources = new Map<string, ts.SourceFile>();
for (const dir of [kernel, join(kernel, "kinds")]) {
  for (const name of readdirSync(dir)) {
    if (!name.endsWith(".ts") || name.endsWith(".test.ts")) continue;
    const path = join(dir, name);
    sources.set(path, ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true));
  }
}

function required<T>(value: T | undefined, label: string): T {
  if (value === undefined) throw new Error(`Missing ${label}`);
  return value;
}

function source(file: string): ts.SourceFile {
  return required(sources.get(join(kernel, file)), file);
}

function firstSegment(path: string): string {
  return path.split(/\.|\[/, 1)[0] ?? "";
}

function visit(node: ts.Node, f: (n: ts.Node) => void): void {
  f(node);
  node.forEachChild((child) => visit(child, f));
}

function binding(name: string, at: ts.Node): ts.Node | undefined {
  const file = at.getSourceFile();
  for (let scope: ts.Node | undefined = at; scope; scope = scope.parent) {
    if (ts.isFunctionDeclaration(scope)) {
      const parameter = scope.parameters.find((p) => ts.isIdentifier(p.name) && p.name.text === name);
      if (parameter?.initializer) return parameter.initializer;
    }
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isCaseClause(scope)) continue;
    for (const item of scope.statements) {
      if (ts.isFunctionDeclaration(item) && item.name?.text === name) return item;
      if (ts.isVariableStatement(item)) {
        const declaration = item.declarationList.declarations.find(
          (d) => ts.isIdentifier(d.name) && d.name.text === name,
        );
        if (declaration !== undefined) return declaration.initializer;
      }
    }
  }
  for (const item of file.statements) {
    if (!ts.isImportDeclaration(item) || !ts.isStringLiteral(item.moduleSpecifier)) continue;
    const names = item.importClause?.namedBindings;
    if (!names || !ts.isNamedImports(names)) continue;
    const specifier = names.elements.find((e) => e.name.text === name);
    if (!specifier) continue;
    const target = sources.get(join(dirname(file.fileName), item.moduleSpecifier.text.replace(/\.js$/, ".ts")));
    if (target) return binding(specifier.propertyName?.text ?? name, target);
  }
  return undefined;
}

function whenKind(condition: ts.Expression, kind: string): boolean | undefined {
  if (ts.isBinaryExpression(condition) && condition.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    const left = whenKind(condition.left, kind);
    return left === false ? false : undefined;
  }
  if (
    ts.isBinaryExpression(condition) &&
    condition.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken &&
    condition.left.getText() === "header.kind" &&
    ts.isStringLiteral(condition.right)
  )
    return condition.right.text === kind;
  return undefined;
}

function fields(expr: ts.Expression, kind: string): string[] {
  if (ts.isStringLiteral(expr)) return [expr.text];
  if (ts.isArrayLiteralExpression(expr)) {
    return expr.elements.flatMap((e) => fields(ts.isSpreadElement(e) ? e.expression : e, kind));
  }
  if (ts.isAsExpression(expr) || ts.isParenthesizedExpression(expr)) return fields(expr.expression, kind);
  if (ts.isIdentifier(expr)) {
    if (expr.text === "TRUST_PATH_FILES" && expr.getSourceFile().fileName === join(kernel, "kinds/release-adopt.ts")) {
      return [...TRUST_PATH_FILES];
    }
    const resolved = binding(expr.text, expr);
    if (resolved) return fields(resolved as ts.Expression, kind);
  }
  if (ts.isConditionalExpression(expr)) {
    const matches = whenKind(expr.condition, kind);
    if (matches === true) return fields(expr.whenTrue, kind);
    if (matches === false) return fields(expr.whenFalse, kind);
    return [...fields(expr.whenTrue, kind), ...fields(expr.whenFalse, kind)];
  }
  if ((ts.isCallExpression(expr) || ts.isNewExpression(expr)) && expr.arguments?.length === 1) {
    if (expr.expression.getText() === "Object.freeze" || expr.expression.getText() === "Set") {
      return fields(required(expr.arguments[0], expr.getText()), kind);
    }
    if (ts.isPropertyAccessExpression(expr.expression) && expr.expression.name.text === "split") {
      return fields(expr.expression.expression, kind).flatMap((value) => value.split(" "));
    }
  }
  throw new Error(`${kind}: cannot resolve kernel fields ${expr.getText()} in ${expr.getSourceFile().fileName}`);
}

// Follow the body readers called by the two fold classifiers. The other entry points use their own named field
// declarations or a lifecycle readKind call. The declarations are read from the production sources above.
function kernelFields(kind: string): Set<string> {
  const fold = source("fold.ts");
  const out = new Set<string>();
  const seen = new Set<ts.Node>();
  function follow(node: ts.Node): void {
    if (seen.has(node)) return;
    seen.add(node);
    if (ts.isConditionalExpression(node)) {
      const match = whenKind(node.condition, kind);
      if (match !== undefined) {
        follow(match ? node.whenTrue : node.whenFalse);
        return;
      }
    }
    if (ts.isIfStatement(node) && whenKind(node.expression, kind) === false) {
      if (node.elseStatement) follow(node.elseStatement);
      return;
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const name = node.expression.text;
      if (name === "ownFields" && node.arguments[0]?.getText() === "body") {
        for (const arg of node.arguments.slice(1)) for (const f of fields(arg, kind)) out.add(f);
        return;
      }
      if (name === "readKind" && node.arguments[1]?.getText() === JSON.stringify(kind)) {
        for (const f of fields(required(node.arguments[2], node.getText()), kind)) out.add(f);
        return;
      }
      if (/^(classify|read|apply)/.test(name) && node.arguments.some((arg) => /^(body|rec|own)$/.test(arg.getText()))) {
        const target = binding(name, node);
        if (target) follow(target);
      }
    }
    node.forEachChild(follow);
  }

  const declarations: Record<string, [string, string[]]> = {
    genesis: ["genesis.ts", ["GENESIS_FIELDS", "OPTIONAL_FIELDS"]],
    regenesis: ["regenesis.ts", ["FIELDS"]],
    "secret.stage": ["kinds/secret-stage.ts", ["FIELDS"]],
    "witness.bind": ["witness.ts", ["BIND_FIELDS"]],
    "defend.settings": ["genesiscarry.ts", ["SETTINGS_FIELDS"]],
  };
  const entry = declarations[kind];
  if (entry) {
    const [file, constants] = entry;
    for (const constant of constants) {
      const declaration = binding(constant, source(file));
      if (!declaration) throw new Error(`${kind}: missing kernel declaration ${constant}`);
      for (const f of fields(declaration as ts.Expression, kind)) out.add(f);
    }
    return out;
  }

  if (kind === "keeper.accept") {
    follow(required(binding("applyAccept", source("keepers.ts")), "keeper.accept reader"));
  } else {
    for (const classifier of ["classify", "classifyResilience"]) {
      // These are local functions inside the fold. Match the production switch and follow fall-through labels.
      visit(fold, (node) => {
        if (!ts.isVariableDeclaration(node) || node.name.getText() !== classifier || !node.initializer) return;
        visit(node.initializer, (statement) => {
          if (!ts.isSwitchStatement(statement) || statement.expression.getText() !== "header.kind") return;
          const clauses = statement.caseBlock.clauses;
          let index = clauses.findIndex(
            (clause) =>
              ts.isCaseClause(clause) && ts.isStringLiteral(clause.expression) && clause.expression.text === kind,
          );
          if (index === -1) return;
          while (index < clauses.length && clauses[index]?.statements.length === 0) index++;
          clauses[index]?.statements.forEach(follow);
        });
      });
    }
  }
  return out;
}

function displaySpecs(words: KindWords): KindWords["fields"] {
  return [...words.fields, ...Object.values(words.variant?.cases ?? {}).flatMap(displaySpecs)];
}

function displayFields(words: KindWords): string[] {
  return displaySpecs(words).map(({ path }) => path);
}

it("keeps every kernel kind's body fields and the signer table in agreement", () => {
  const differences: string[] = [];
  for (const kind of Object.keys(KIND_CLASSES) as (keyof typeof KIND_CLASSES)[]) {
    const declared = kernelFields(kind);
    const words = WARRANT_DATA.kinds[kind];
    expect(words, kind).toBeDefined();
    const displayed = new Set(displayFields(required(words, kind)).map(firstSegment));
    for (const field of declared) if (!displayed.has(field)) differences.push(`${kind}.${field}: missing from signer`);
    for (const field of displayed)
      if (!declared.has(field)) differences.push(`${kind}.${field}: missing from kernel reader`);
  }
  expect(differences).toEqual([]);
});

// These validators read object fields separately from the record header. Take both required and optional keys from
// the actual checks. A canonical JSON row renders its entire object, including keys whose grammar is dynamic.
const nestedReaders = [
  { kinds: ["genesis", "quorum.set"], path: "quorum", file: "genesis.ts", reader: "readQuorums", value: "v" },
  { kinds: ["genesis"], path: "install", file: "genesis.ts", reader: "readGenesis", value: "install" },
  { kinds: ["genesis"], path: "install.hub", file: "genesis.ts", reader: "readHub", value: "v" },
  { kinds: ["genesis"], path: "setup", file: "genesis.ts", reader: "readGenesis", value: "setup" },
  { kinds: ["genesis"], path: "recovery", file: "genesis.ts", reader: "readGenesis", value: "recovery" },
  { kinds: ["keeper.invite"], path: "person", file: "keepers.ts", reader: "readPerson", value: "v" },
  { kinds: ["suppress"], path: "target", file: "kinds/exceptions.ts", reader: "readTarget", value: "v" },
  { kinds: ["defend.order_end"], path: "ref", file: "kinds/order.ts", reader: "readOrderEnd", value: "body.ref" },
  { kinds: ["defend.order_review"], path: "ref", file: "kinds/order.ts", reader: "readOrderReview", value: "body.ref" },
  {
    kinds: ["defend.order_review"],
    path: "report",
    file: "kinds/order.ts",
    reader: "readOrderReview",
    value: "body.report",
  },
  { kinds: ["keeper.accept", "keeper.confirm"], path: "ref", file: "keepers.ts", reader: "readRef", value: "ref" },
  { kinds: ["accept_class"], path: "class", file: "kinds/exceptions.ts", reader: "readClass", value: "v" },
  { kinds: ["pass.extend"], path: "finding", file: "kinds/exceptions.ts", reader: "readPassFinding", value: "v" },
  { kinds: ["defend.enable"], path: "scope", file: "genesiscarry.ts", reader: "readDefend", value: "scope" },
  { kinds: ["genesis"], path: "defend", file: "genesiscarry.ts", reader: "readDefend", value: "v" },
  { kinds: ["genesis"], path: "defend.scope", file: "genesiscarry.ts", reader: "readDefend", value: "scope" },
  { kinds: ["genesis"], path: "defend.hold[]", file: "genesiscarry.ts", reader: "readHold", value: "v" },
  { kinds: ["genesis"], path: "defend.hold[].policy_ids", file: "genesiscarry.ts", reader: "readHold", value: "p" },
  { kinds: ["genesis"], path: "model", file: "genesiscarry.ts", reader: "readModel", value: "v" },
  { kinds: ["genesis"], path: "model.planner_endpoint", file: "genesiscarry.ts", reader: "readModel", value: "p" },
  { kinds: ["defend.enable"], path: "hold[]", file: "genesiscarry.ts", reader: "readHold", value: "v" },
  { kinds: ["defend.enable"], path: "hold[].policy_ids", file: "genesiscarry.ts", reader: "readHold", value: "p" },
  ...(["defend.enable", "defend.settings"] as const).flatMap((kind) => [
    {
      kinds: [kind],
      path: kind === "defend.enable" ? "settings.deploy_assumers[]" : "deploy_assumers[]",
      file: "genesiscarry.ts",
      reader: "readDeployAssumers",
      value: "x",
    },
    {
      kinds: [kind],
      path: kind === "defend.enable" ? "settings.breakglass[]" : "breakglass[]",
      file: "genesiscarry.ts",
      reader: "readBreakglass",
      value: "x",
    },
  ]),
  {
    kinds: ["defend.enable", "defend.disable", "policy.change"],
    path: "member_deployment",
    file: "kinds/member-deployment.ts",
    reader: "readMemberDeploymentRef",
    value: "value",
  },
  {
    kinds: ["defend.enable"],
    path: "defend_deployment",
    file: "kinds/defend-deployment.ts",
    reader: "readDefendDeployment",
    value: "value",
  },
  {
    kinds: ["defend.enable"],
    path: "defend_deployment.outputs",
    file: "kinds/defend-deployment.ts",
    reader: "readDefendDeployment",
    value: "outputs",
  },
  { kinds: ["defend.order"], path: "template", file: "kinds/order.ts", reader: "readManagedOrder", value: "t" },
  { kinds: ["defend.order"], path: "exclude", file: "kinds/order.ts", reader: "readManagedOrder", value: "x" },
  { kinds: ["defend.order"], path: "caps", file: "kinds/order.ts", reader: "readManagedOrder", value: "c" },
  {
    kinds: ["chain.acknowledge"],
    path: "fork",
    file: "kinds/chain-acknowledge.ts",
    reader: "readChainAcknowledge",
    value: "f",
  },
  { kinds: ["proof.order"], path: "scope", file: "kinds/proof.ts", reader: "readProofOrder", value: "scope" },
  {
    kinds: ["proof.seal", "proof.publish", "proof.end", "proof.withdraw"],
    path: "ref",
    file: "kinds/proof.ts",
    reader: "readRef",
    value: "v",
  },
  {
    kinds: ["install.params"],
    path: "changes[]",
    file: "kinds/install-params.ts",
    reader: "readInstallParams",
    value: "c",
  },
  {
    kinds: ["witness.channels", "genesis"],
    path: "channels[]",
    file: "kinds/witness-channels.ts",
    reader: "readChannel",
    value: "v",
  },
  {
    kinds: ["witness.channels"],
    path: "channel_deployment",
    file: "kinds/witness-channels.ts",
    reader: "readChannelDeployment",
    value: "value",
  },
  {
    kinds: ["witness.channels"],
    path: "channel_deployment.placements[]",
    file: "kinds/witness-channels.ts",
    reader: "readChannelDeployment",
    value: "row",
  },
  {
    kinds: ["witness.channels"],
    path: "channel_deployment.sealed[]",
    file: "kinds/witness-channels.ts",
    reader: "readChannelDeployment",
    value: "entry",
  },
  {
    kinds: ["policy.change"],
    path: "stack_deployment",
    file: "kinds/stack-policy-deployment.ts",
    reader: "validStackPolicyDeployment",
    value: "value",
  },
  { kinds: ["release.adopt"], path: "from", file: "kinds/release-adopt.ts", reader: "readFrom", value: "v" },
  {
    kinds: ["release.adopt"],
    path: "trust_paths",
    file: "kinds/release-adopt.ts",
    reader: "readTrustPaths",
    value: "v",
  },
  { kinds: ["genesis"], path: "install.release", file: "genesis.ts", reader: "readRelease", value: "v" },
  { kinds: ["genesis"], path: "install.params[]", file: "genesis.ts", reader: "readParams", value: "p" },
  { kinds: ["genesis"], path: "people[]", file: "genesis.ts", reader: "readPeople", value: "p" },
  { kinds: ["genesis"], path: "signing", file: "genesis.ts", reader: "readGenesis", value: "signing" },
  { kinds: ["genesis"], path: "witness", file: "witness.ts", reader: "readWitnessBinding", value: "v" },
  { kinds: ["genesis"], path: "egress", file: "genesiscarry.ts", reader: "readEgress", value: "v" },
  { kinds: ["genesis"], path: "invite", file: "genesiscarry.ts", reader: "readInvite", value: "v" },
  { kinds: ["defend.order"], path: "scope", file: "kinds/order.ts", reader: "scopeOf", value: "v" },
  { kinds: ["defend.order"], path: "window", file: "kinds/order.ts", reader: "windowOf", value: "v" },
  { kinds: ["defend.order"], path: "origin", file: "kinds/order.ts", reader: "originOf", value: "v" },
  { kinds: ["defend.order"], path: "may_contain", file: "kinds/order.ts", reader: "readNightWatchOrder", value: "m" },
  ...["may_contain.roles[]", "may_contain.users[]", "origin.roles[]", "origin.users[]"].map((path) => ({
    kinds: ["defend.order"] as const,
    path,
    file: "kinds/order.ts",
    reader: "principals",
    value: "p",
  })),
] as const;

// Some exact-key readers use a set or an array to reject any other key.
const nestedConstants = [
  { kinds: ["genesis"], path: "clusters[]", file: "genesis.ts", constant: "CLUSTER_FIELDS" },
  { kinds: ["genesis"], path: "policy[]", file: "policykeys.ts", constant: "CHANGE_FIELDS" },
  { kinds: ["genesis"], path: "assurance[]", file: "policykeys.ts", constant: "CHANGE_FIELDS" },
  { kinds: ["genesis"], path: "defend.settings", file: "genesiscarry.ts", constant: "SETTINGS_FIELDS" },
  { kinds: ["defend.enable"], path: "settings", file: "genesiscarry.ts", constant: "SETTINGS_FIELDS" },
  { kinds: ["policy.change"], path: "change", file: "policykeys.ts", constant: "CHANGE_FIELDS" },
  {
    kinds: ["policy.change", "suppress", "accept_class", "pass.extend"],
    path: "effect",
    file: "effect.ts",
    constant: "EFFECT_FIELDS",
  },
  { kinds: ["credential.add"], path: "credential", file: "enrol.ts", constant: "CLAIM_FIELDS" },
  { kinds: ["keeper.accept"], path: "credentials[]", file: "enrol.ts", constant: "CLAIM_FIELDS" },
  { kinds: ["genesis", "regenesis"], path: "keeper.credentials[]", file: "enrol.ts", constant: "CLAIM_FIELDS" },
  { kinds: ["release.adopt"], path: "guards", file: "trust.ts", constant: "GUARDED_CODE" },
  { kinds: ["release.adopt"], path: "trust", file: "trust.ts", constant: "TRUST_FILES" },
] as const;

// Readers that enforce an exact object by counting the keys and then reading every allowed property.
const nestedProperties = [
  ...(
    [
      ["row", "local_deployment[]"],
      ["row.target", "local_deployment[].target"],
      ["row.parameters", "local_deployment[].parameters"],
    ] as const
  ).map(([value, path]) => ({
    kinds: ["defend.disable"] as const,
    path,
    file: "kinds/defend-deployment.ts",
    reader: "validDefendStandDown",
    value,
  })),
  ...(
    [
      ["item", "deployment_intents[]"],
      ["item.target", "deployment_intents[].target"],
      ["intent", "deployment_intent"],
      ["intent.target", "deployment_intent.target"],
      ["intent.parameters", "deployment_intent.parameters"],
    ] as const
  ).map(([value, path]) => ({
    kinds: ["install.params"] as const,
    path,
    file: "kinds/install-params.ts",
    reader: "readInstallParams",
    value,
  })),
  {
    kinds: ["approve", "withdraw", "veto", "countermand", "revoke", "pass.extend"],
    path: "ref",
    file: "fold.ts",
    reader: "readRef",
    value: "ref",
  },
  {
    kinds: ["policy.change", "suppress", "accept_class", "pass.extend"],
    path: "effect.basis",
    file: "effect.ts",
    reader: "readEffect",
    value: "basis",
  },
  { kinds: ["genesis", "regenesis"], path: "keeper", file: "regenesis.ts", reader: "readRegenesis", value: "keeper" },
  { kinds: ["regenesis"], path: "recovery", file: "regenesis.ts", reader: "readRegenesis", value: "recovery" },
  { kinds: ["genesis"], path: "carry", file: "generation.ts", reader: "readGenerationCarry", value: "o" },
  {
    kinds: ["genesis"],
    path: "defend_deployment",
    file: "genesis-deployment.ts",
    reader: "readGenesisDeployment",
    value: "v",
  },
  {
    kinds: ["genesis"],
    path: "defend_deployment.facts",
    file: "genesis-deployment.ts",
    reader: "readGenesisDeployment",
    value: "f",
  },
] as const;

function ownedProperties(node: ts.Node, value: string): Set<string> {
  const properties = new Set<string>();
  visit(node, (n) => {
    if (ts.isPropertyAccessExpression(n) && n.expression.getText() === value) properties.add(n.name.text);
    if (ts.isCallExpression(n) && n.expression.getText() === "Object.hasOwn" && n.arguments[0]?.getText() === value) {
      const key = n.arguments[1];
      if (key && ts.isStringLiteral(key)) properties.add(key.text);
    }
    if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer?.getText() === value) {
      for (const item of n.name.elements) properties.add((item.propertyName ?? item.name).getText());
    }
  });
  return properties;
}

it("compares nested exact-key checks with the signer paths", () => {
  const differences: string[] = [];
  function compare(kind: keyof typeof KIND_CLASSES, path: string, declared: ReadonlySet<string>) {
    const specs = displaySpecs(required(WARRANT_DATA.kinds[kind], kind));
    const paths = specs.map((spec) => spec.path);
    const children = new Set(
      paths.filter((p) => p.startsWith(`${path}.`)).map((p) => firstSegment(p.slice(path.length + 1))),
    );
    if (
      specs.some(
        (spec) =>
          (spec.as === "json" &&
            (path === spec.path || path.startsWith(`${spec.path}.`) || path.startsWith(`${spec.path}[]`))) ||
          spec.path === path,
      )
    )
      return;
    for (const field of declared)
      if (!children.has(field)) differences.push(`${kind}.${path}.${field}: missing from signer`);
    for (const field of children)
      if (!declared.has(field)) differences.push(`${kind}.${path}.${field}: missing from kernel reader`);
  }
  for (const { kinds, path, file, reader, value } of nestedReaders) {
    const node = required(binding(reader, source(file)), `${file}:${reader}`);
    for (const kind of kinds) {
      const declared = new Set<string>();
      visit(node, (n) => {
        if (!ts.isCallExpression(n) || n.arguments[0]?.getText() !== value) return;
        if (!["exactly", "hasExactly", "ownFields"].includes(n.expression.getText())) return;
        for (const arg of n.arguments.slice(1)) for (const f of fields(arg, kind)) declared.add(f);
      });
      expect(declared.size, `${kind}.${path}: no nested declaration in ${reader}`).toBeGreaterThan(0);
      compare(kind, path, declared);
    }
  }
  for (const { kinds, path, file, constant } of nestedConstants) {
    const node = required(binding(constant, source(file)), `${file}:${constant}`) as ts.Expression;
    for (const kind of kinds) compare(kind, path, new Set(fields(node, kind)));
  }
  for (const { kinds, path, file, reader, value } of nestedProperties) {
    const node = required(binding(reader, source(file)), `${file}:${reader}`);
    const declared = ownedProperties(node, value);
    expect(declared.size, `${file}:${reader}`).toBeGreaterThan(0);
    for (const kind of kinds) compare(kind, path, declared);
  }
  for (const kind of Object.keys(KIND_CLASSES) as (keyof typeof KIND_CLASSES)[]) {
    const audited = new Set(
      [...nestedReaders, ...nestedConstants, ...nestedProperties]
        .filter((item) => item.kinds.some((k) => k === kind))
        .map((item) => item.path),
    );
    for (const field of displayFields(required(WARRANT_DATA.kinds[kind], kind))) {
      const parts = field.split(".");
      for (let index = 1; index < parts.length; index++) {
        const container = parts.slice(0, index).join(".");
        if (!audited.has(container) && !audited.has(container.replace(/\[\]$/, ""))) {
          differences.push(`${kind}.${container}: missing a nested reader check`);
        }
      }
    }
  }
  expect(differences).toEqual([]);
});

it("keeps the class fact map grammar equal on both signing readers and the kernel", () => {
  const kernelReader = source("kinds/exceptions.ts");
  const display = source("describe.ts");
  const browser = readFileSync("src/signer/page.ts", "utf8");
  const patterns = required(binding("PATTERNS", display), "warrant map grammar") as ts.Expression;
  expect(ts.isObjectLiteralExpression(patterns)).toBe(true);
  if (!ts.isObjectLiteralExpression(patterns)) throw new Error("expected warrant map grammar");
  for (const [name, local] of [
    ["FACT_KEY", "fact"],
    ["FACT_TOKEN", "fact_token"],
  ] as const) {
    const pattern = required(binding(name, kernelReader), name).getText();
    const property = patterns.properties.find((p) => ts.isPropertyAssignment(p) && p.name.getText() === local);
    expect(property && ts.isPropertyAssignment(property) && property.initializer.getText()).toBe(pattern);
    expect(browser).toContain(`${local}: ${pattern},`);
  }
  const max = required(binding("MAX_CLASS_FACTS", kernelReader), "kernel class fact bound").getText();
  expect(required(binding("MAX_FACTS", display), "warrant class fact bound").getText()).toBe(max);
  expect(browser).toContain(`keys.length < 1 || keys.length > ${max}`);
  expect(WARRANT_DATA.kinds.accept_class?.fields).toContainEqual({ path: "class.facts", label: "Fact", as: "map" });
});

it("uses the kernel's channel event list on the signing sheet", () => {
  const reader = required(binding("CHANNEL_EVENTS", source("kinds/witness-channels.ts")), "channel event list");
  expect(WARRANT_DATA.channel_events).toEqual(fields(reader as ts.Expression, "witness.channels"));
  expect(WARRANT_DATA.kinds["witness.channels"]?.fields).toContainEqual({
    path: "channels[].events",
    label: "Channel {n}: events",
    as: "channel-events",
    opt: true,
  });
});

// These kinds have nested values whose dedicated readers are outside this walk.
it("shows removal stack tuples with every field read by the kernel", () => {
  const read = required(binding("readRemovalStacks", source("kinds/removal-stacks.ts")), "removal tuple reader");
  const show = required(binding("removalStackRow", source("describe.ts")), "removal tuple display");
  function positions(node: ts.Node): string[] {
    const found: string[][] = [];
    visit(node, (row) => {
      if (ts.isVariableDeclaration(row) && ts.isArrayBindingPattern(row.name))
        found.push(row.name.elements.map((part) => part.getText()));
    });
    expect(found).toHaveLength(1);
    return found[0] ?? [];
  }
  const input = positions(read);
  const display = positions(show);
  const lengths: number[] = [];
  visit(read, (node) => {
    if (ts.isBinaryExpression(node) && node.left.getText() === "row.length" && ts.isNumericLiteral(node.right)) {
      lengths.push(Number(node.right.text));
    }
  });
  expect(lengths).toEqual([input.length]);
  expect(display).toHaveLength(input.length);
  for (const term of display) {
    let rendered = false;
    visit(show, (node) => {
      if (ts.isTemplateSpan(node) && node.expression.getText().split(" ?? ")[0] === term) rendered = true;
    });
    expect(rendered, term).toBe(true);
  }
  expect(WARRANT_DATA.kinds["install.decommission"]?.fields).toContainEqual({
    path: "stack_targets",
    label: "Removal stack",
    as: "removalstacks",
    opt: true,
  });
});

it("covers the settings accepted by the Defend reader at their signed size limit", () => {
  const words = required(WARRANT_DATA.kinds["defend.settings"], "Defend settings warrant");
  const settings = kernelFields("defend.settings");
  expect(new Set(words.fields.map(({ path }) => path))).toEqual(settings);
  for (const spec of words.fields) {
    expect(spec.as, spec.path).toBe("json");
    expect(spec.max, spec.path).toBe(MAX_SETTING_BYTES);
  }
});

it("shows the exact signed policy value for every policy key", () => {
  expect(WARRANT_DATA.policy_keys).toEqual(POLICY_KEYS);
  expect(WARRANT_DATA.kinds["policy.change"]?.fields).toContainEqual({
    path: "change.value",
    label: "Value",
    as: "policyvalue",
    opt: true,
    max: 16_384,
  });
});

const NESTED_UNWALKED = {} as const;

function findDrafters(): string[] {
  const sites = new Map<string, number>();
  const recordCalls = new Set([
    "draftAuthority",
    "authorityDraftForm",
    "draftGenesis",
    "reviewPairing",
    "pairFirstSignature",
    "issueFoundingDraft",
    "draftPolicyChange",
    "draftSuppress",
    "draftAcceptClass",
    "draftRenew",
    "draftEnd",
    "draftPassExtend",
    "draftForm",
    "typedForm",
  ]);
  const add = (key: string) => sites.set(key, (sites.get(key) ?? 0) + 1);
  for (const directory of ["src/authority", "src/console", "src/cli", "src/gate", "src/setup", "src/signer"]) {
    for (const file of readdirSync(directory, { recursive: true, encoding: "utf8" })) {
      if (!file.endsWith(".ts") || /(?:^|\/)__|\.test\.ts$/.test(file)) continue;
      const path = join(directory, file);
      const code = readFileSync(path, "utf8");
      const ast = ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true);
      visit(ast, (node) => {
        if (ts.isObjectLiteralExpression(node) && path.startsWith("src/console/")) {
          const ctx = node.properties.find((prop) => prop.name?.getText() === "ctx");
          if (ctx && ts.isPropertyAssignment(ctx) && ctx.initializer.getText() === "AUTHORITY_CTX")
            add(`${path}#authority-body`);
        }
        if (!ts.isCallExpression(node)) return;
        const call = node.expression.getText();
        if (recordCalls.has(call)) add(`${path}#${call}`);
        if (call !== "canon" && call !== "canonical") return;
        const object = node.arguments[0];
        if (!object || !ts.isObjectLiteralExpression(object)) return;
        const keys = new Set(object.properties.flatMap((p) => (p.name ? [p.name.getText()] : [])));
        if (path.startsWith("src/gate/") && keys.has("defend_deployment")) add(`${path}#defend-deployment-fields`);
        if (keys.has("setup") && /confirmed:\s*transcript\.digest/.test(object.getText()))
          add(`${path}#paired-authority-body`);
      });
    }
  }
  return [...sites]
    .flatMap(([key, count]) => Array.from({ length: count }, (_, offset) => `${key}:${offset + 1}`))
    .sort();
}

const DRAFTERS_WALKED = [
  "src/console/authority/draft.ts#authority-body:1",
  "src/console/authority/ember-forms.ts#authorityDraftForm:1",
  "src/console/authority/keeper-accept.ts#authority-body:1",
  "src/console/authority/effect-draft.ts#draftAuthority:1",
  "src/console/authority/unsaved.ts#authorityDraftForm:1",
  "src/console/authority/routes.ts#draftAuthority:3",
  "src/console/authority/routes.ts#draftAuthority:5",
  "src/console/authority/routes.ts#draftAuthority:8",
  "src/console/authority/routes.ts#draftAuthority:9",
  "src/console/authority/routes.ts#draftPolicyChange:1",
  "src/console/authority/routes.ts#draftPolicyChange:2",
  "src/console/authority/routes.ts#draftPolicyChange:3",
  "src/console/pages/settings/defend-rehearsal.ts#authorityDraftForm:1",
  "src/console/pages/settings/defend-templates.ts#authorityDraftForm:1",
  "src/console/pages/settings/defend.ts#authorityDraftForm:1",
  "src/console/pages/settings/defend.ts#draftForm:1",
  "src/console/pages/settings/defend.ts#draftForm:2",
  "src/console/pages/settings/defend.ts#draftForm:3",
  "src/console/pages/settings/defend.ts#draftForm:4",
  "src/console/pages/settings/defend.ts#draftForm:5",
  "src/console/pages/settings/defend.ts#draftForm:6",
  "src/console/pages/settings/defend.ts#draftForm:7",
  "src/console/pages/settings/defend.ts#draftForm:8",
  "src/console/pages/settings/people.ts#typedForm:1",
  "src/console/pages/uninstall.ts#authorityDraftForm:1",
  "src/console/pages/release.ts#authorityDraftForm:1",
  "src/console/pages/keepers.ts#draftForm:1",
  "src/console/pages/keepers.ts#draftForm:2",
  "src/console/pages/keepers.ts#draftForm:3",
  "src/console/pages/keepers.ts#draftForm:4",
  "src/console/pages/keepers.ts#draftForm:6",
  "src/console/pages/passkeys.ts#draftForm:1",
  "src/console/pages/settings/people.ts#authorityDraftForm:1",
  "src/console/pages/settings/people.ts#authorityDraftForm:2",
  "src/console/pages/settings/people.ts#authorityDraftForm:3",
  "src/console/pages/settings/people.ts#draftForm:1",
  "src/console/pages/settings/people.ts#draftForm:2",
  "src/console/pages/settings/people.ts#draftForm:3",
  "src/console/pages/settings/people.ts#draftForm:4",
  "src/console/pages/settings/people.ts#typedForm:2",
  "src/console/pages/settings/people.ts#typedForm:3",
  "src/console/pages/keepers.ts#authorityDraftForm:1",
  "src/console/pages/keepers.ts#authorityDraftForm:2",
  "src/console/pages/keepers.ts#draftForm:5",
  "src/console/authority/exceptions.ts#draftAuthority:1",
  "src/console/authority/exceptions.ts#draftRenew:1",
  "src/console/authority/routes.ts#draftAcceptClass:1",
  "src/console/authority/routes.ts#draftEnd:1",
  "src/console/authority/routes.ts#draftPassExtend:1",
  "src/console/authority/routes.ts#draftRenew:1",
  "src/console/authority/routes.ts#draftSuppress:1",
  "src/console/pages/finding.ts#authorityDraftForm:1",
  "src/console/pages/harden.ts#authorityDraftForm:1",
  "src/console/pages/harden.ts#authorityDraftForm:2",
  "src/console/pages/needs.ts#authorityDraftForm:1",
  "src/console/pages/settings/exceptions.ts#authorityDraftForm:1",
  "src/console/pages/settings/exceptions.ts#authorityDraftForm:2",
  "src/console/pages/settings/exceptions.ts#authorityDraftForm:3",
  "src/console/authority/routes.ts#draftAuthority:6",
  "src/console/authority/routes.ts#draftAuthority:7",
  "src/console/pages/case-decide.ts#authorityDraftForm:1",
  "src/console/pages/case-decide.ts#authorityDraftForm:2",
  "src/console/authority/routes.ts#draftAuthority:1",
  "src/console/pages/settings/alerts.ts#authorityDraftForm:1",
  "src/console/pages/settings/alerts.ts#authorityDraftForm:2",
  "src/console/authority/routes.ts#draftAuthority:2",
  "src/authority/genesis-pairing.ts#paired-authority-body:1",
  "src/console/authority/genesis.ts#authority-body:1",
  "src/console/pages/genesis.ts#authorityDraftForm:1",
  "src/console/pages/genesis.ts#authorityDraftForm:2",
  "src/console/pages/genesis.ts#draftGenesis:1",
  "src/console/pages/genesis.ts#draftGenesis:2",
  "src/console/pages/onboarding.ts#authorityDraftForm:1",
  "src/console/pages/onboarding.ts#authorityDraftForm:2",
  "src/console/pages/onboarding.ts#authorityDraftForm:3",
  "src/gate/head-wiring.ts#defend-deployment-fields:1",
  "src/setup/first-signature.ts#reviewPairing:1",
  "src/setup/founding-draft.ts#draftGenesis:1",
  "src/cli/publication-approval.ts#draftAuthority:1",
  "src/console/authority/routes.ts#draftAuthority:4",
  "src/console/pages/pending.ts#authorityDraftForm:1",
  "src/console/pages/rule.ts#authorityDraftForm:1",
  "src/console/pages/settings/licence.ts#authorityDraftForm:1",
  "src/setup/dispatch.ts#draftAuthority:1",
  "src/setup/edge-switch.ts#draftAuthority:1",
  "src/console/pages/params.ts#authorityDraftForm:1",
  "src/console/pages/rules-updates.ts#authorityDraftForm:1",
  "src/console/pages/settings/watching.ts#authorityDraftForm:1",
  "src/console/pages/settings/watching.ts#authorityDraftForm:2",
  "src/console/authority/policy-form.ts#authorityDraftForm:1",
  "src/console/authority/policy-form.ts#authorityDraftForm:2",
] as const;
// The seven Proof producers have no rendered-form case because no shipped console form drafts them: the guard
// tools/proof-unreachable.test.ts keeps src/console/authority/proof-forms.ts reachable only from the draft route's
// marker handling and the CLI publication path, and no renderer writes that marker. That guard is their account
// here; the test below fails if it is ever lifted while they still have no rendered-form case.
const PROOF_GUARDED_PRODUCERS = [
  "src/console/authority/proof-forms.ts#(module)#af3ccc-07717d",
  "src/console/authority/proof-forms.ts#orderFields#cb1bc4-33fc9d",
  "src/console/authority/proof-forms.ts#sealFields#5d73bb-f3a81f",
  "src/console/authority/proof-forms.ts#proofForm#8a8092-00a3ed",
  "src/console/authority/proof-forms.ts#proofForm#9d10e4-0c9508",
  "src/console/authority/routes.ts#draftRoute#3b8dd3-3f4a3b",
  "src/console/authority/routes.ts#draftRoute#e78539-21b408",
] as const;

const DRAFTERS_UNWALKED: Readonly<Record<string, string>> = {
  "src/setup/dispatch.ts#issueFoundingDraft:1":
    "driven end to end only by a live install (the dispatcher's bridge into first-signature pairing needs a verified installed release, staged mailbox rows, a reviewed journal and a landed readback): proven by the fresh-install walk of each candidate; the paired compiler and the terminal reader they call are walked here",
  "src/setup/dispatch.ts#pairFirstSignature:1":
    "driven end to end only by a live install (the dispatcher's bridge into first-signature pairing needs a verified installed release, staged mailbox rows, a reviewed journal and a landed readback): proven by the fresh-install walk of each candidate; the paired compiler and the terminal reader they call are walked here",
};

it("accounts for each source-discovered drafter and prints the open coverage", () => {
  const found = findDrafters();
  const listed = Object.keys(DRAFTERS_UNWALKED);
  const walked = new Set<string>(DRAFTERS_WALKED);
  process.stdout.write(
    [
      `Authority drafter census: ${walked.size} of ${found.length} site IDs registered.`,
      ...Object.entries(DRAFTERS_UNWALKED).map(([site, proof]) => `${site} — ${proof}`),
      "",
    ].join("\n"),
  );
  const expected = new Set([...walked, ...listed]);
  const missing = found.filter((site) => !expected.has(site));
  const stale = [...expected].filter((site) => !found.includes(site));
  expect({ missing, stale }, JSON.stringify({ nested: NESTED_UNWALKED, unwalked: DRAFTERS_UNWALKED }, null, 2)).toEqual(
    { missing: [], stale: [] },
  );
});

it("accounts for the producers that reach an authority body serializer", () => {
  const remaining = new Map<string, number>();
  for (const [scope, fingerprints] of Object.entries(DRAFT_PRODUCER_REGISTRY)) {
    for (const fingerprint of fingerprints) {
      const key = `${scope}#${fingerprint}`;
      remaining.set(key, (remaining.get(key) ?? 0) + 1);
    }
  }
  const missing: string[] = [];
  const forms = new Set<string>();
  const path = "src/console/pages/draft-trace-negative.ts";
  const fixture = [
    'import { draftAuthority as draft } from "../authority/draft.js";',
    "const helper = () => ({ flag: true });",
    'function fields() { return { nested: "fixture" }; }',
    'const input = { kind: "defend.settings", cls: "defend", actor: "k_01J9Q7AAAAAAAAAAAAAAAAAAAA", note: "Review." };',
    "type State = Parameters<typeof draft>[0];",
    "const direct = (state: State, now: Date) => draft(state, { ...input, fields: JSON.stringify(fields()) }, now);",
    "const spread = (state: State, now: Date) => draft(state, { ...input, fields: JSON.stringify({ ...helper() }) }, now);",
    'const action = "/authority/defend.enable/draft";',
    `export const form = \`<form method="post" action="\${action}"></form>\`;`,
    "function late() { return JSON.stringify({ late: true }); }",
    "const fallback = (state: State, now: Date, given?: string) => draft(state, { ...input, fields: given ?? late() }, now);",
  ].join("\n");
  const producers = draftProducers({ [path]: fixture });
  const production = producers.filter((producer) => producer.path !== path);
  const negatives: string[] = [];
  process.stdout.write(`Authority producer trace: ${production.length} source expressions.\n`);
  for (const producer of producers) {
    for (const kind of producer.formKinds ?? []) forms.add(kind);
    const count = remaining.get(producer.key) ?? 0;
    if (count === 0) {
      const location = `${producer.path}:${producer.line}`;
      if (producer.path === path) negatives.push(location);
      else missing.push(`${location}: ${producer.expression}`);
    } else if (count === 1) remaining.delete(producer.key);
    else remaining.set(producer.key, count - 1);
  }
  expect(negatives).toEqual(expect.arrayContaining([2, 3, 9, 10].map((line) => `${path}:${line}`)));
  expect({ missing, stale: [...remaining.keys()] }).toEqual({ missing: [], stale: [] });
  const caseByProducer = new Map<string, (typeof VERIFIED_DRAFT_CASES)[number]>();
  for (const testCase of VERIFIED_DRAFT_CASES) {
    for (const key of testCase.producers) {
      expect(caseByProducer.has(key), `${key}: linked to two different cases`).toBe(false);
      caseByProducer.set(key, testCase);
    }
  }
  const counts = new Map<string, number>();
  for (const { key } of production) counts.set(key, (counts.get(key) ?? 0) + 1);
  // A repeated key is the same expression text in the same enclosing function more than once. Its occurrences
  // are told apart by their ordinal among identical expressions in that function, in file order — never by line
  // number, so unrelated lines added above them cannot move a case onto the wrong branch or off its producer.
  const ordinals = new Map<(typeof production)[number], number>();
  for (const key of counts.keys()) {
    production
      .filter((producer) => producer.key === key)
      .sort((a, b) => a.line - b.line)
      .forEach((producer, index) => {
        ordinals.set(producer, index + 1);
      });
  }
  const linked = new Set<string>();
  const unlinked = new Set<string>();
  const repeatedCases = new Map<string, Set<(typeof VERIFIED_DRAFT_CASES)[number]>>();
  for (const producer of production) {
    // Identical expressions can make different decisions in different branches of the same route.
    const repeated = (counts.get(producer.key) ?? 0) > 1;
    const key = repeated ? `${producer.key}#${ordinals.get(producer)}` : producer.key;
    const witness = caseByProducer.get(key);
    const location = repeated
      ? `${producer.key}#${ordinals.get(producer)} at ${producer.path}:${producer.line}`
      : `${producer.path}:${producer.line}`;
    if (repeated || FULLY_LINKED_PRODUCER_FILES.includes(producer.path))
      expect(witness, `${location}: no runtime case linked`).toBeDefined();
    if (witness === undefined) {
      unlinked.add(producer.key);
      continue;
    }
    if (repeated) {
      const used = repeatedCases.get(producer.key) ?? new Set();
      expect(used.has(witness), `${location}: repeated expression linked to another branch's case`).toBe(false);
      used.add(witness);
      repeatedCases.set(producer.key, used);
    }
    if (producer.formKinds !== undefined) expect(producer.formKinds, location).toContain(witness.kind);
    linked.add(key);
  }
  expect([...linked].sort()).toEqual([...caseByProducer.keys()].sort());
  process.stdout.write(`Authority producer runtime links: ${linked.size} of ${production.length}.\n`);
  expect([...unlinked].sort(), "producers with no runtime case").toEqual([...PROOF_GUARDED_PRODUCERS].sort());
  process.stdout.write(
    `Authority producers accounted: ${production.length} of ${production.length} (${PROOF_GUARDED_PRODUCERS.length} by the Proof guard).\n`,
  );
  const registeredKinds = new Set<string>([...DEFEND_DRAFT_CASES, ...PEOPLE_DRAFT_CASES].map(({ kind }) => kind));
  for (const kind of EMBER_DRAFT_KINDS) registeredKinds.add(kind);
  for (const kind of FINDING_DRAFT_KINDS) registeredKinds.add(kind);
  registeredKinds.add(HARDEN_POLICY_DRAFT_KIND);
  registeredKinds.add(LICENCE_DRAFT_KIND);
  for (const kind of ["install.params", "install.decommission", "pass.extend"]) registeredKinds.add(kind);
  for (const kind of PENDING_DRAFT_KINDS) registeredKinds.add(kind);
  for (const [kind] of CASE_DRAFT_CASES) registeredKinds.add(kind);
  registeredKinds.add(TEACH_DRAFT_KIND);
  registeredKinds.add("genesis"); // The normal and paired enrolment fixtures submit this form.
  for (const { kind } of alertDraftCases("", "", "")) registeredKinds.add(kind);
  if (SUPPRESSION_DRAFT_CASES.includes("end")) registeredKinds.add("revoke");
  registeredKinds.add("quorum.set"); // Covered by the People quorum round trip.
  registeredKinds.add("keeper.accept"); // Covered by the invited approver's enrolment journey in keepers.test.ts.
  if (SPARE_DRAFT_PAGES.length > 0) registeredKinds.add("credential.add");
  if (RELEASE_DRAFT_CASES.length > 0) registeredKinds.add("release.adopt");
  expect(forms).toEqual(registeredKinds);
}, 60_000);

it("holds the seven Proof producers to the guard that keeps them out of the shipped console", () => {
  const guard = readFileSync("tools/proof-unreachable.test.ts", "utf8");
  expect(guard).toContain(
    '"src/console/authority/proof-forms": ["src/console/authority/routes.ts", "src/cli/authority.ts"]',
  );
  const offenders: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, name.name);
      if (name.isDirectory()) walk(path);
      else if (name.name.endsWith(".ts") && !name.name.endsWith(".test.ts")) {
        const text = readFileSync(path, "utf8");
        if (text.includes("proof_form") || text.includes("proof-forms")) offenders.push(path);
      }
    }
  };
  walk("src/console/pages");
  expect(offenders, "a shipped page writes the Proof form marker or imports its drafters").toEqual([]);
  for (const key of PROOF_GUARDED_PRODUCERS) {
    const cut = key.lastIndexOf("#");
    expect(DRAFT_PRODUCER_REGISTRY[key.slice(0, cut)], key).toContain(key.slice(cut + 1));
  }
});
