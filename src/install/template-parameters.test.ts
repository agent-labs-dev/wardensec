import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Json, parseTemplateStrict } from "../release/canon.js";
import { validDeploymentParameters } from "./template-parameters.js";

const directory = "infra/cloudformation";

describe.each(readdirSync(directory).filter((name) => name.endsWith(".yaml")))("%s parameters", (name) => {
  const { Parameters: declarations } = parseTemplateStrict(readFileSync(`${directory}/${name}`)) as {
    Parameters?: Record<string, Record<string, Json>>;
  };

  it("requires the signed value and enforces each declared parameter's constraints", () => {
    for (const [name, spec] of Object.entries(declarations ?? {})) {
      const one = { Parameters: { [name]: spec } };
      const accepts = (value: string) => validDeploymentParameters(one, { [name]: value });
      expect(validDeploymentParameters(one, {}), name).toBe(false);
      expect(accepts("{{resolve:ssm:a}}"), name).toBe(false);
      if (Array.isArray(spec.AllowedValues)) {
        expect(accepts("outside-the-allowed-values"), name).toBe(false);
        for (const value of spec.AllowedValues) expect(accepts(String(value)), name).toBe(true);
      }
      if (typeof spec.AllowedPattern === "string") {
        const pattern = new RegExp(`^(?:${spec.AllowedPattern})(?![\\s\\S])`, "u");
        const invalid = ["", "?", " ", "invalid\ninput", "a".repeat(5000)].find((value) => !pattern.test(value));
        expect(invalid, name).toBeDefined();
        expect(accepts(invalid ?? ""), name).toBe(false);
      }
      if (spec.Type === "Number") expect(accepts("NaN"), name).toBe(false);
      if (typeof spec.MinValue === "number") expect(accepts(String(spec.MinValue - 1)), name).toBe(false);
      if (typeof spec.MaxValue === "number") expect(accepts(String(spec.MaxValue + 1)), name).toBe(false);
      if (typeof spec.MaxLength === "number") expect(accepts("a".repeat(spec.MaxLength + 1)), name).toBe(false);
    }
  });
});
