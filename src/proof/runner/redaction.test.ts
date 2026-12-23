import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonValue } from "../../model/primitives.js";
import { REDACTED_FIELDS, redactParams, redactResponse } from "./redaction.js";

interface FieldCase {
  name: string;
  field: string;
  response: JsonValue;
}
interface CredCase {
  name: string;
  response: JsonValue;
  canaries: string[];
}
const FX = JSON.parse(
  readFileSync(new URL("./__fixtures__/redaction.json", import.meta.url), "utf8").replace(/\{(AKIA|ASIA)\}/g, "$1"),
) as {
  fields: FieldCase[];
  credentials: CredCase[];
};

const keysOf = (v: JsonValue): string[] =>
  Array.isArray(v)
    ? v.flatMap(keysOf)
    : v !== null && typeof v === "object"
      ? Object.entries(v).flatMap(([k, x]) => [k, ...keysOf(x)])
      : [];

describe("field redaction", () => {
  it("has a fixture for each named field", () => {
    const named = new Set(FX.fields.map((f) => f.field.toLowerCase()));
    for (const f of REDACTED_FIELDS) expect(named.has(f.toLowerCase()), f).toBe(true);
  });

  for (const c of FX.fields) {
    it(`drops ${c.field}: ${c.name}`, () => {
      const r = redactResponse(c.response);
      const text = JSON.stringify(r.value);
      expect(text).not.toMatch(/canary-/);
      expect(keysOf(r.value).map((k) => k.toLowerCase())).not.toContain(c.field.toLowerCase());
      expect(r.fields).toBeGreaterThanOrEqual(1);
    });
  }

  it("keeps the rest of the answer, so the agent still sees the shape", () => {
    const r = redactResponse(FX.fields[0]?.response ?? null);
    expect(r.value).toEqual({ Configuration: { FunctionName: "billing-run" } });
  });

  it("counts one per field dropped", () => {
    const r = redactResponse({ a: { Environment: 1 }, b: [{ env: 2 }, { data: 3 }], USERDATA: 4, Variables: 5 });
    expect(r.fields).toBe(5);
  });
});

describe("credential redaction", () => {
  for (const c of FX.credentials) {
    it(`removes every credential: ${c.name}`, () => {
      const r = redactResponse(c.response);
      const text = JSON.stringify(r.value);
      for (const canary of c.canaries) expect(text).not.toContain(canary);
      expect(r.credentials).toBeGreaterThanOrEqual(1);
    });
  }

  it("leaves ARNs, account ids and resource names readable", () => {
    const value = {
      Role: { Arn: "arn:aws:iam::222222222222:role/OrgAdmin", RoleName: "OrgAdmin", RoleId: "AROAEXAMPLEEXAMPLE1" },
      Account: "222222222222",
    };
    const r = redactResponse(value);
    expect(r.value).toEqual(value);
    expect(r.credentials).toBe(0);
    expect(r.fields).toBe(0);
  });

  it("redacts what a call carries before the log keeps it", () => {
    const r = redactParams({
      RoleArn: "arn:aws:iam::222222222222:role/wardensec-proof/foothold-abc123-3",
      WebIdentityToken: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW0ifQ.c2lnbmF0dXJlLWNhbmFyeQ",
      SecretString: "canary-param-12",
    });
    const text = JSON.stringify(r.value);
    expect(text).toContain("foothold-abc123-3");
    expect(text).not.toContain("eyJhbGci");
    expect(text).not.toContain("canary-param-12");
  });
});
