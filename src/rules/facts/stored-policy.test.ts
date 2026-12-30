import { readdirSync, readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { h } from "../__fixtures__/V-037.js";

// Policy evaluation works on the stored shape. The rules that read a stored policy statement's resources are found
// from their source (a statement schema with a Resource list); each says how it compares them, and none reads them as
// the clear text the store never holds.
const root = new URL("../", import.meta.url);
const sources = (readdirSync(root, { recursive: true, encoding: "utf8" }) as string[])
  .filter((p) => p.endsWith(".ts") && !p.endsWith(".test.ts") && !p.includes("__fixtures__"))
  .map((path) => ({ path, text: readFileSync(new URL(path, root), "utf8") }));
const readers = sources.filter(({ text }) => /\b(?:Not)?Resource: z\.array\(z\.string\(\)\)/.test(text));

// "any": only Resource "*" or a "wild:" marker; "shape": also equality with a keyed hash, and the stored S3 resource
// shape (normalise/s3-resource.ts), which an end-to-end normaliser test covers (edge/V-037.policy.test.ts,
// core/V-011.test.ts, iam/privilege.saved.test.ts).
const MODES: Readonly<Record<string, "any" | "shape">> = {
  "core/V-004.ts": "any",
  "core/V-011.ts": "shape",
  "core/V-041.ts": "any",
  "iam/privilege.ts": "shape",
  "posture/V-011a.ts": "any",
  "shared/bucket-policy.ts": "shape",
};

it("declares how every rule that reads stored policy resources compares them", () => {
  expect(readers.map(({ path }) => path).sort()).toEqual(Object.keys(MODES).sort());
});

it.each(readers)("$path never reads a policy resource as clear text", ({ path, text }) => {
  expect(text).not.toMatch(/startsWith\("arn:|:s3:::/);
  expect(text.includes("ResourceShape")).toBe(MODES[path] === "shape");
});

it("stores resources in the forms the rules compare", () => {
  const out = normalisePolicyDocument(
    {
      Statement: [
        {
          Effect: "Allow",
          Principal: "*",
          Action: "s3:PutObject",
          Resource: [
            "*",
            "arn:aws:s3:::site/*",
            "arn:aws:s3:::site/a.js",
            "arn:aws:s3:::site",
            "arn:aws:iam::*:role/x",
          ],
        },
      ],
    },
    "material.Policy",
    h,
  );
  const [statement] = (out?.policy.Statement ?? []) as Record<string, unknown>[];
  expect(statement?.Resource).toEqual(
    [
      "*",
      `wild:${h("arn:aws:s3:::site/*")}`,
      h("arn:aws:s3:::site/a.js"),
      h("arn:aws:s3:::site"),
      `wild:${h("arn:aws:iam::*:role/x")}`,
    ].sort(),
  );
  expect(JSON.stringify(out?.policy)).not.toContain("arn:");
  expect(statement?.ResourceShape).toEqual(
    [
      { s3_entry: `wild:${h("arn:aws:s3:::site/*")}`, s3_bucket_h: h("site"), s3_key: "all" },
      { s3_entry: h("arn:aws:s3:::site/a.js"), s3_bucket_h: h("site"), s3_key: "exact" },
      { s3_entry: h("arn:aws:s3:::site"), s3_bucket_h: h("site"), s3_key: "bucket" },
    ].sort((a, b) => a.s3_entry.localeCompare(b.s3_entry)),
  );
});
