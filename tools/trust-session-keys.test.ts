import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnValue, parseTemplate } from "./cfn.js";
import { ROOT } from "./policy-docs.js";
import { glob } from "./policy-eval.js";

// STS authorises the tags and the source identity of an AssumeRole call as requests of their own, and neither carries
// sts:RoleSessionName. A statement that allows sts:TagSession or sts:SetSourceIdentity only under a session-name
// condition therefore never allows them, and every assume that passes tags or a source identity is refused. Every
// policy in every template and organisation file is read, each branch of each condition function included.

const SESSION_ACTIONS = ["sts:SetSourceIdentity", "sts:TagSession"];
const CFN_DIR = "infra/cloudformation";
const ORG_DIR = "infra/org";

type Node = CfnValue | unknown;

interface Found {
  file: string;
  statement: Record<string, unknown>;
}

const isRecord = (v: Node): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Every policy statement under a value: inline mappings, JSON documents held in strings (Fn::Sub bodies) and the
 * templates a StackSet carries in its TemplateBody.
 */
function statements(value: Node, file: string, out: Found[] = []): Found[] {
  if (typeof value === "string") {
    const text = value.trimStart();
    if (text.startsWith('{"Version"')) statements(JSON.parse(value) as Node, file, out);
    else if (text.startsWith("AWSTemplateFormatVersion")) statements(parseTemplate(value), file, out);
    return out;
  }
  if (Array.isArray(value)) {
    for (const v of value) statements(v, file, out);
    return out;
  }
  if (!isRecord(value)) return out;
  if (typeof value.Effect === "string" && (value.Action !== undefined || value.NotAction !== undefined))
    out.push({ file, statement: value });
  for (const v of Object.values(value)) statements(v, file, out);
  return out;
}

const strings = (v: unknown): string[] =>
  typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** The session actions an Allow statement grants. */
function grantsSessionAction(s: Record<string, unknown>): string[] {
  if (s.Effect !== "Allow" || s.Action === undefined) return [];
  const actions = strings(s.Action);
  return SESSION_ACTIONS.filter((a) => actions.some((p) => glob(p, a, true)));
}

/** The condition operators of a statement that test sts:RoleSessionName, read through condition functions. */
function sessionNameTests(condition: unknown): string[] {
  const hits: string[] = [];
  const walk = (v: unknown, operator: string) => {
    if (Array.isArray(v)) for (const x of v) walk(x, operator);
    else if (isRecord(v))
      for (const [k, x] of Object.entries(v)) {
        if (k.toLowerCase() === "sts:rolesessionname") hits.push(operator);
        walk(x, k.startsWith("Fn::") ? operator : k);
      }
  };
  walk(condition, "");
  return hits;
}

function violations(found: readonly Found[]): string[] {
  return found.flatMap(({ file, statement }) => {
    const actions = grantsSessionAction(statement);
    const tests = sessionNameTests(statement.Condition);
    return actions.length > 0 && tests.length > 0
      ? [`${file} ${String(statement.Sid ?? "")}: ${actions.join(", ")} under ${tests.join(", ")} sts:RoleSessionName`]
      : [];
  });
}

function everyStatement(): Found[] {
  const out: Found[] = [];
  for (const name of readdirSync(join(ROOT, CFN_DIR))
    .filter((f) => f.endsWith(".yaml"))
    .sort()) {
    const file = `${CFN_DIR}/${name}`;
    statements(parseTemplate(readFileSync(join(ROOT, file), "utf8")), file, out);
  }
  for (const name of readdirSync(join(ROOT, ORG_DIR))
    .filter((f) => f.endsWith(".json"))
    .sort()) {
    const file = `${ORG_DIR}/${name}`;
    statements(JSON.parse(readFileSync(join(ROOT, file), "utf8")) as Node, file, out);
  }
  return out;
}

describe("session tags and source identity", () => {
  const found = everyStatement();

  it("are never allowed under a session-name condition, in any template or organization policy", () => {
    expect(violations(found)).toEqual([]);
  });

  it("reads the trusts that grant them, the installer's and the Defend roles' included", () => {
    const granting = found.filter((f) => grantsSessionAction(f.statement).length > 0);
    const files = new Set(granting.map((f) => f.file));
    for (const f of ["base", "member-defend", "hub", "member", "org", "spoke", "defend"])
      expect(files, f).toContain(`${CFN_DIR}/wardensec-${f}.yaml`);
    // The installer's source-identity grant (each trust shape) and the Defend roles' two (tags, source identity).
    const base = granting.filter((f) => f.file === `${CFN_DIR}/wardensec-base.yaml`);
    expect(base.filter((f) => f.statement.Action === "sts:SetSourceIdentity").length).toBeGreaterThanOrEqual(3);
    const defend = granting.filter((f) => f.file === `${CFN_DIR}/wardensec-member-defend.yaml`);
    expect(defend.map((f) => f.statement.Action).sort()).toEqual([
      "sts:SetSourceIdentity",
      "sts:SetSourceIdentity",
      "sts:TagSession",
      "sts:TagSession",
    ]);
  });

  it("keeps the session name on every assume that grants it beside them", () => {
    // Where a template names a session pattern for sts:AssumeRole, the statement still names it.
    const named = found.filter(
      (f) =>
        f.statement.Effect === "Allow" &&
        strings(f.statement.Action).includes("sts:AssumeRole") &&
        sessionNameTests(f.statement.Condition).length > 0,
    );
    const files = new Set(named.map((f) => f.file));
    for (const f of ["base", "member-defend"]) expect(files, f).toContain(`${CFN_DIR}/wardensec-${f}.yaml`);
    expect(named.every((f) => strings(f.statement.Action).join() === "sts:AssumeRole")).toBe(true);
  });

  it("flags a statement that grants either under a session name, through a condition function too", () => {
    const combined = {
      Effect: "Allow",
      Action: ["sts:AssumeRole", "sts:SetSourceIdentity"],
      Condition: { StringLike: { "sts:RoleSessionName": "x-*" } },
    };
    const wildcard = {
      Effect: "Allow",
      Action: "sts:*",
      Condition: { "Fn::If": ["C", { StringEquals: { "STS:RoleSessionName": "x" } }, {}] },
    };
    const split = {
      Effect: "Allow",
      Action: "sts:SetSourceIdentity",
      Condition: { Null: { "sts:SourceIdentity": "false" } },
    };
    const doc = JSON.stringify({ Version: "2012-10-17", Statement: [combined] });
    expect(violations(statements({ a: combined, b: wildcard, c: split, d: { "Fn::Sub": [doc, {}] } }, "t"))).toEqual([
      "t : sts:SetSourceIdentity under StringLike sts:RoleSessionName",
      "t : sts:SetSourceIdentity, sts:TagSession under StringEquals sts:RoleSessionName",
      "t : sts:SetSourceIdentity under StringLike sts:RoleSessionName",
    ]);
  });
});
