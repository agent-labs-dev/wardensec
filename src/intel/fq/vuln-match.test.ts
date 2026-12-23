import { describe, expect, it } from "vitest";
import { FQ_RELATIONS } from "./types.js";

describe("the vuln.match relation", () => {
  const fields = FQ_RELATIONS["vuln.match"];

  it("holds typed fields only: closed enums and handles, nothing free", () => {
    for (const f of fields) expect(["enum", "handle"]).toContain(f.type);
    for (const f of fields) if (f.type === "enum") expect(f.values.length).toBeGreaterThan(0);
  });

  it("names the package and the advisory as word handles", () => {
    for (const name of ["package", "advisory"]) {
      const f = fields.find((x) => x.name === name);
      expect(f).toEqual({ name, type: "handle", kinds: ["word"] });
    }
  });

  it("has no field that reads a version, a path or a description", () => {
    expect(fields.map((f) => f.name).join(",")).not.toMatch(/version|path|text|summary|description|installed|fixed/);
  });
});
