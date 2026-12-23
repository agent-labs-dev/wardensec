import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { HUB_DEPLOYMENT_ARCHIVES } from "../../src/install/deployment-intent.js";
import { type Json, parseTemplateStrict } from "../../src/release/canon.js";
import { INLINE_TEMPLATE_MAX } from "../../src/release/manifest.js";
import { flowScalar } from "./inline-foundation.js";
import { shippedTemplate } from "./shipped.js";
import { releaseFoundationTemplate, signedReleaseTemplates } from "./tree.js";

// CloudFormation reads templates with a strict YAML 1.1 parser. Warden's own parser and the JavaScript YAML libraries
// accept text that it refuses: a plain scalar holding `?` inside a flow sequence stopped every fresh install. Every
// template the release ships, packed and pinned as the release tree makes it, with each template a stack set carries
// inside its TemplateBody, is therefore read here by Warden's strict parser AND scanned by YAML 1.1's rule for plain
// scalars inside flow collections (PyYAML's scan_plain, which CloudFormation's parser shares).

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SOURCES = "infra/cloudformation";

/** Every template a release ships, by the name it is read under, as the release tree writes it. */
function shippedTemplates(): Map<string, Buffer> {
  const digest = "a".repeat(64);
  const hub = Object.fromEntries(Object.values(HUB_DEPLOYMENT_ARCHIVES).map((name) => [name, digest]));
  const out = new Map<string, Buffer>();
  // Every template in the checkout, so one the release tree starts to ship later is already read.
  for (const name of readdirSync(join(ROOT, SOURCES))
    .filter((n) => n.endsWith(".yaml"))
    .sort())
    out.set(`checkout ${name}`, shippedTemplate(readFileSync(join(ROOT, SOURCES, name))));
  for (const { name, bytes } of signedReleaseTemplates(ROOT, digest, hub)) out.set(name, bytes);
  const foundation = releaseFoundationTemplate(ROOT);
  out.set(foundation.name, foundation.bytes);
  for (const [name, bytes] of [...out]) {
    const nested = new Map<string, string>();
    collect(parseTemplateStrict(bytes), name, nested);
    for (const [at, text] of nested) out.set(at, Buffer.from(text, "utf8"));
  }
  return out;
}

/** The templates a template carries: the release foundation and every stack set's TemplateBody. */
function collect(value: Json, at: string, into: Map<string, string>): void {
  if (Array.isArray(value))
    value.forEach((v, n) => {
      collect(v, `${at}[${n}]`, into);
    });
  if (value === null || typeof value !== "object" || Array.isArray(value)) return;
  for (const [key, child] of Object.entries(value)) {
    if (key === "TemplateBody" && typeof child === "string") into.set(`${at}.TemplateBody`, child);
    else if (key === "WardensecReleaseFoundation" && typeof child === "string")
      into.set(`${at}.${key}`, Buffer.from(child, "base64").toString("utf8"));
    else collect(child, `${at}.${key}`, into);
  }
}

/**
 * Each plain scalar inside a flow collection that YAML 1.1 cannot read whole, with its line and column. Outside flow
 * collections, quoted scalars, comments and block scalars are passed over; inside one, a plain scalar ends at `,`, `[`,
 * `]`, `{`, `}`, at `?`, at `: ` and at ` #`, so any of them left inside its text is a fault: CloudFormation stops on it.
 */
function flowPlainFaults(text: string): string[] {
  const faults: string[] = [];
  const lines = text.split("\n");
  let depth = 0;
  let block: number | null = null;
  for (let row = 0; row < lines.length; row++) {
    const line = lines[row] as string;
    const indent = line.length - line.trimStart().length;
    if (block !== null) {
      if (line.trim() === "" || indent > block) continue;
      block = null;
    }
    let i = 0;
    let scalarStart = -1;
    const end = (at: number) => {
      if (scalarStart < 0) return;
      const body = line.slice(scalarStart, at).trim();
      if (depth > 0 && body !== "" && /[?#]|: /.test(body)) faults.push(`${row + 1}:${scalarStart + 1} ${body}`);
      scalarStart = -1;
    };
    while (i < line.length) {
      const ch = line[i] as string;
      const start = i === 0 || /[\s[{,]/.test(line[i - 1] as string);
      if (ch === "#" && start) {
        end(i);
        break;
      }
      // JSON-style flow text puts a value's quote right after the colon of a quoted key.
      if ((ch === '"' || ch === "'") && (start || (depth > 0 && line[i - 1] === ":")) && scalarStart < 0) {
        let j = i + 1;
        while (j < line.length) {
          if (ch === '"' && line[j] === "\\") j += 2;
          else if (ch === "'" && line[j] === "'" && line[j + 1] === "'") j += 2;
          else if (line[j] === ch) break;
          else j++;
        }
        if (j >= line.length) faults.push(`${row + 1}:${i + 1} a quoted scalar this scan cannot follow across lines`);
        i = j + 1;
        continue;
      }
      if (depth === 0 && /^[|>][-+0-9]*\s*$/.test(line.slice(i)) && start) {
        block = indent;
        break;
      }
      if ("[{".includes(ch)) {
        end(i);
        depth++;
      } else if ("]}".includes(ch)) {
        end(i);
        depth = Math.max(0, depth - 1);
      } else if (ch === ",") {
        end(i);
      } else if (depth > 0 && ch === "!" && start && scalarStart < 0) {
        while (i < line.length && !/[\s,\]}]/.test(line[i] as string)) i++;
        continue;
      } else if (depth > 0 && ch === ":" && (scalarStart < 0 || /[\s,\]}]/.test(line[i + 1] ?? " "))) {
        // The value indicator: after a quoted key it starts nothing; after a plain key it ends it.
        end(i);
      } else if (depth > 0 && scalarStart < 0 && !/\s/.test(ch)) {
        scalarStart = i;
      }
      i++;
    }
    end(line.length);
  }
  return faults;
}

describe("every shipped template, read as CloudFormation reads it", () => {
  const templates = shippedTemplates();

  it("finds the packed and pinned templates, the foundation and the stack sets' templates", () => {
    const names = [...templates.keys()];
    expect(names).toEqual(
      expect.arrayContaining([
        "wardensec-boundaries.yaml",
        "wardensec-base.yaml",
        "wardensec-release-foundation.yaml",
        "wardensec-release.yaml.Metadata.WardensecReleaseFoundation",
      ]),
    );
    expect(names.some((name) => name.endsWith(".TemplateBody"))).toBe(true);
    expect(names.filter((name) => /^checkout [^.]+\.yaml$/.test(name)).length).toBe(
      readdirSync(join(ROOT, SOURCES)).filter((n) => n.endsWith(".yaml")).length,
    );
  });

  it("parses every one with Warden's own strict parser and keeps an inline template within CloudFormation's limit", () => {
    const failed: string[] = [];
    for (const [name, bytes] of templates) {
      try {
        parseTemplateStrict(bytes);
      } catch (error) {
        failed.push(`${name}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    expect(failed).toEqual([]);
    expect(templates.get("wardensec-boundaries.yaml")?.length).toBeLessThanOrEqual(INLINE_TEMPLATE_MAX);
  });

  it("holds no plain scalar inside a flow collection that YAML 1.1 cannot read whole, in any of them", () => {
    const faults = [...templates].flatMap(([name, bytes]) =>
      flowPlainFaults(bytes.toString("utf8")).map((fault) => `${name} ${fault}`),
    );
    expect(faults).toEqual([]);
  });

  it.each([
    [
      "k: [!If [IsEcs,!Sub arn:aws:iam::*:policy/Wardensec-Deploy-Ecs-?,x]]\n",
      ["1:21 arn:aws:iam::*:policy/Wardensec-Deploy-Ecs-?"],
    ],
    ['k: {"Sid":"a?b", k: v?}\n', ["1:21 v?"]],
    ['k: [!Sub "arn:aws:iam::*:policy/Wardensec-Deploy-Ecs-?", AWS::NoValue, aws:SourceArn]\n', []],
    ["k: a?b\nd: |\n  [x?y]\n", []],
    ['k: [it\'s, "q?"]  # c?\n', []],
  ])("scans %j as YAML 1.1 does", (text, expected) => {
    expect(flowPlainFaults(text)).toEqual(expected);
  });
});

// The packer's own scalars, held to YAML 1.1's flow rules from the indicator list itself, not from the packer's
// pattern: no flow indicator, `?`, `#` or quote anywhere, no indicator first, no `: ` and no `:` last, no space at
// either end, and no word YAML 1.1 reads as a boolean, null or number. This half needs no Python.
const FLOW_UNSAFE = /[,[\]{}?#'"\t\n\r]|: |:$|^[-?:,[\]{}#&*!|>'"%@`\s]|\s$/;
const YAML11_IMPLICIT =
  /^(?:y|Y|yes|Yes|YES|n|N|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF|null|Null|NULL|~|[-+]?(?:\.\d|\d)[\d_.:eE+-]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)|<<|=)$/;

describe("the inline packer's flow scalars", () => {
  it("quotes every string of every packed template that YAML 1.1 cannot read as a plain flow scalar", () => {
    const unsafe: string[] = [];
    const visit = (value: Json, at: string) => {
      if (Array.isArray(value))
        value.forEach((v, n) => {
          visit(v, `${at}[${n}]`);
        });
      else if (typeof value === "string") check(value, at);
      else if (value !== null && typeof value === "object")
        for (const [key, child] of Object.entries(value)) {
          check(key, `${at} key`);
          visit(child, `${at}.${key}`);
        }
    };
    const check = (text: string, at: string) => {
      const emitted = flowScalar(text);
      const plain = !emitted.startsWith('"') && !emitted.startsWith("'");
      if (plain && (FLOW_UNSAFE.test(emitted) || YAML11_IMPLICIT.test(emitted))) unsafe.push(`${at}: ${emitted}`);
    };
    let packed = 0;
    for (const name of readdirSync(join(ROOT, SOURCES)).filter((n) => n.endsWith(".yaml"))) {
      const source = readFileSync(join(ROOT, SOURCES, name), "utf8");
      if (!/^# @wardensec compact inline foundation$/m.test(source)) continue;
      packed++;
      visit(parseTemplateStrict(shippedTemplate(Buffer.from(source))), name);
    }
    expect(packed).toBeGreaterThan(0);
    expect(unsafe).toEqual([]);
  });

  it.each([
    "arn:aws:iam::*:policy/Wardensec-Deploy-Ecs-?",
    "a,b",
    "[x]",
    "{x}",
    "a #b",
    "a: b",
    "ends:",
    "yes",
    "Off",
    "null",
    "12",
    "1_000",
    ".5",
    "-x",
    " x",
    "x ",
    "it's",
  ])("never emits %j as a plain flow scalar", (text) => {
    const emitted = flowScalar(text);
    expect(emitted.startsWith('"') || emitted.startsWith("'"), emitted).toBe(true);
    expect(parseTemplateStrict(Buffer.from(`k: [${emitted}]\n`))).toEqual({ k: [text] });
  });

  it.each([
    "arn:aws:iam::*:policy/Wardensec-Deploy",
    "AWS::NoValue",
    "aws:ResourceTag/wardensec:install",
    "a.b-c_d/e=f+g",
  ])("keeps %j plain, as CloudFormation already reads it", (text) => {
    expect(flowScalar(text)).toBe(text);
  });
});
