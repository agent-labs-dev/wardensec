import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { type CfnValue, parseTemplate } from "./cfn.js";

// The CloudFormation console shows every Description to the person filling in the stack, and AWS keeps resource
// descriptions where an auditor reads them. A design token such as <GLOBAL_REGION> there reads as a form left unfilled.
const ROOT = fileURLToPath(new URL("../", import.meta.url));
const DIR = join(ROOT, "infra/cloudformation");
const TOKEN = /<[A-Z_]+>/;
const WORDS = new Set(["Description", "ConstraintDescription", "AssertDescription"]);

function described(v: CfnValue, path: string, out: [string, string][]): [string, string][] {
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) described(x, `${path}[${i}]`, out);
  } else if (v !== null && typeof v === "object")
    for (const [k, x] of Object.entries(v)) {
      if (WORDS.has(k) && typeof x === "string") out.push([`${path}.${k}`, x]);
      else described(x, `${path}.${k}`, out);
    }
  return out;
}

const templates = readdirSync(DIR).filter((f) => f.endsWith(".yaml"));

describe("template descriptions", () => {
  it("reads every template", () => {
    expect(templates.length).toBeGreaterThan(10);
  });

  it.each(templates)("%s names no design token in a description", (file) => {
    const words = described(parseTemplate(readFileSync(join(DIR, file), "utf8")), file, []);
    expect(words.length).toBeGreaterThan(0);
    expect(words.filter(([, w]) => TOKEN.test(w))).toEqual([]);
  });

  it("would catch one", () => {
    expect(described({ Parameters: { R: { Description: "<GLOBAL_REGION> only" } } }, "t", [])).toEqual([
      ["t.Parameters.R.Description", "<GLOBAL_REGION> only"],
    ]);
  });
});
