import { describe, expect, it } from "vitest";
import type { EvidenceKind } from "../../model/evidence.js";
import { rule } from "./__fixtures__/estate.js";
import { FIELD_TABLE, FIELDS_SHA256, type FieldDef } from "./fields.js";
import { RELATIONS } from "./relations.js";
import type { P, Wdc1Rule } from "./types.js";
import {
  admits,
  isWdcRefusal,
  scopeOf,
  type ValidatedWdc1,
  validatePredicate,
  validateRule,
  WDC_REFUSAL_CODES,
  WDC_SENTENCES,
  type WdcRefusal,
} from "./validate.js";

// the closed refusals, each from a fixture; attacker text admits only eq, ne, in and has_tag; the limits; the needs a
// rule derives.

const OPTS = { table: FIELD_TABLE, fields_sha256: FIELDS_SHA256 };
const IMDS: Wdc1Rule["match"] = {
  over: "asset",
  kind: "ec2.instance",
  where: { eq: ["MetadataOptions.HttpTokens", "optional"] },
};

function refused(input: unknown, opts: Parameters<typeof validateRule>[1] = OPTS): WdcRefusal {
  const r = validateRule(input, opts);
  if (!isWdcRefusal(r)) throw new Error("expected a refusal");
  return r;
}
function accepted(input: unknown, opts: Parameters<typeof validateRule>[1] = OPTS): ValidatedWdc1 {
  const r = validateRule(input, opts);
  if (isWdcRefusal(r)) throw new Error(`refused: ${r.code} at ${JSON.stringify(r.at)}`);
  return r;
}
const chain = (depth: number): P => (depth <= 1 ? { eq: ["State.Name", "x"] } : { not: chain(depth - 1) });

const FIXTURES: Record<(typeof WDC_REFUSAL_CODES)[number], () => WdcRefusal> = {
  WDC_SCHEMA: () => refused(rule(IMDS, { severity: "critical" as never })),
  WDC_FIELD: () => refused(rule({ ...IMDS, where: { eq: ["NoSuchField", "x"] } })),
  WDC_OP: () => refused(rule({ ...IMDS, where: { lt: ["MetadataOptions.HttpTokens", 3] } })),
  WDC_LIMIT: () => refused(rule({ ...IMDS, where: { not: { not: { not: { not: IMDS.where } } } } })),
  WDC_JOIN: () => refused(rule({ ...IMDS, join: { via: "bucket_kms_key", where: IMDS.where, mode: "any" } })),
  WDC_UNREADABLE: () =>
    refused(rule({ over: "event", calls: ["example.amazonaws.com|DoThing"], where: { eq: ["read_only", false] } })),
  WDC_BUDGET: () =>
    refused(rule(IMDS), {
      ...OPTS,
      counts: {
        records: { "ec2.instance": 200_001 },
        edges: {},
        events: {},
        values: { "ec2.instance|MetadataOptions.HttpTokens": { sum: 0, max: 0 } },
      },
    }),
  WDC_FIELDS_STALE: () => refused(rule(IMDS, { fields_sha256: "0".repeat(64) })),
};

describe("WDC1 validator: refusals", () => {
  for (const code of WDC_REFUSAL_CODES) {
    it(`${code} from its fixture, with its sentence and never the rule's text`, () => {
      const r = FIXTURES[code]();
      expect(r.code).toBe(code);
      expect(r.sentence).toBe(WDC_SENTENCES[code]);
      expect(JSON.stringify(r)).not.toMatch(/optional|NoSuchField|DoThing|IMDSv1/);
    });
  }

  it("accepts a well-formed rule and names its needs", () => {
    const v = accepted(rule(IMDS));
    expect(v.needs).toEqual(["ec2.instance"]);
    expect(v.nodes).toBe(1);
  });

  it("refuses critical, a non-CR id, an unknown key and a non-printable title as WDC_SCHEMA", () => {
    expect(refused(rule(IMDS, { id: "P-001" })).code).toBe("WDC_SCHEMA");
    expect(refused({ ...rule(IMDS), extra: 1 }).code).toBe("WDC_SCHEMA");
    expect(refused(rule(IMDS, { title: "tab\there" })).code).toBe("WDC_SCHEMA");
    expect(refused(rule({ ...IMDS, where: { regex: ["Name", ".*"] } as never })).code).toBe("WDC_SCHEMA");
    expect(refused({ toJSON: () => undefined }).code).toBe("WDC_SCHEMA");
    // A pack rule may be critical under its own id.
    expect(
      accepted(rule(IMDS, { id: "P-001" as never, severity: "critical" as never }), { ...OPTS, pack: true }).rule.id,
    ).toBe("P-001");
  });

  it("refuses a kind outside the table (k8s) and has_tag where no tags field exists as WDC_FIELD", () => {
    expect(refused(rule({ over: "asset", kind: "k8s.workload", where: { exists: "kind" } })).code).toBe("WDC_FIELD");
    expect(refused(rule({ ...IMDS, where: { has_tag: { key: "env", value: "prod" } } })).code).toBe("WDC_FIELD");
  });

  it("refuses a literal of the wrong type for its field as WDC_OP", () => {
    expect(refused(rule({ ...IMDS, where: { eq: ["MetadataOptions.HttpTokens", "sometimes"] } })).code).toBe("WDC_OP");
    expect(refused(rule({ ...IMDS, where: { eq: ["EnaSupport", "yes"] } })).code).toBe("WDC_OP");
    expect(refused(rule({ ...IMDS, where: { eq: ["account", "12345"] } })).code).toBe("WDC_OP");
    expect(refused(rule({ ...IMDS, where: { lt: ["LaunchTime", 1.5] } })).code).toBe("WDC_OP");
    expect(refused(rule({ ...IMDS, where: { eq: ["region", "Mars"] } })).code).toBe("WDC_OP");
    expect(accepted(rule({ ...IMDS, where: { eq: ["region", "eu-west-1"] } })).ok).toBe(true);
  });

  it("refuses a join that is not declared, or not from the rule's kind, as WDC_JOIN", () => {
    expect(refused(rule({ ...IMDS, join: { via: "instance_bucket", where: IMDS.where, mode: "any" } })).code).toBe(
      "WDC_JOIN",
    );
    const ok = accepted(
      rule({ ...IMDS, join: { via: "instance_role", where: { lt: ["CreateDate", 30] }, mode: "any" } }),
    );
    expect(ok.needs).toEqual(["ec2.instance", "iam.role"]);
  });

  it("refuses the opt-in read calls with the fix, and admits them once read calls are on", () => {
    const r = rule({ over: "event", calls: ["s3.amazonaws.com|DeleteObject"], where: { eq: ["read_only", false] } });
    const off = refused(r);
    expect(off.code).toBe("WDC_UNREADABLE");
    expect(off.fix).toBe("turn_on_read_calls");
    expect(refused(r, { ...OPTS, read_calls_on: ["sign", "management"] }).code).toBe("WDC_UNREADABLE");
    expect(accepted(r, { ...OPTS, read_calls_on: ["object_data"] }).needs).toEqual(["ev:object_data/DeleteObject"]);
    expect(accepted(r, { ...OPTS, read_calls_on: true }).needs).toEqual(["ev:object_data/DeleteObject"]);
  });

  it("derives event needs from the calls, and the identity kinds from a principal predicate", () => {
    const v = accepted(
      rule({
        over: "event",
        calls: ["iam.amazonaws.com|CreateAccessKey", "cloudtrail.amazonaws.com|StopLogging"],
        where: { all: [{ eq: ["mfa", false] }, { in: ["source.ip_class", ["tor_exit", "known_bad"]] }] },
        principal: { where: { lt: ["CreateDate", 7] } },
      }),
    );
    expect(v.needs).toEqual(["ev:key/CreateAccessKey", "ev:tamper/StopLogging", "iam.role", "iam.user"]);
  });
});

describe("WDC1 validator: attacker text", () => {
  const attacker = Object.entries(FIELD_TABLE.kinds).flatMap(([kind, fs]) =>
    (fs ?? []).filter((f) => f.attacker_text).map((f) => ({ kind: kind as EvidenceKind, f })),
  );
  const atom = (op: string, f: FieldDef): P =>
    ({
      eq: { eq: [f.name, "build-agent"] },
      ne: { ne: [f.name, "build-agent"] },
      in: { in: [f.name, ["a", "b"]] },
      exists: { exists: f.name },
      lt: { lt: [f.name, 3] },
      le: { le: [f.name, 3] },
      gt: { gt: [f.name, 3] },
      ge: { ge: [f.name, 3] },
      cidr_in: { cidr_in: [f.name, ["10.0.0.0/8"]] },
      account_in: { account_in: [f.name, ["123456789012"]] },
      is: { is: [f.name, ["0123456789abcdef0123456789abcdef"]] },
    })[op] as P;

  it("the table has attacker-text fields to hold", () => {
    expect(attacker.length).toBeGreaterThan(5);
  });

  it("admits only eq, ne and in on every attacker-text field, and refuses every ordering, range or presence test", () => {
    for (const { kind, f } of attacker) {
      for (const op of ["eq", "ne", "in"]) {
        const r = validateRule(rule({ over: "asset", kind, where: atom(op, f) }), OPTS);
        expect(r.ok, `${kind} ${f.name} ${op}`).toBe(true);
      }
      for (const op of ["exists", "lt", "le", "gt", "ge", "cidr_in", "account_in", "is"]) {
        const r = validateRule(rule({ over: "asset", kind, where: atom(op, f) }), OPTS);
        expect(r.ok ? "ok" : r.code, `${kind} ${f.name} ${op}`).toBe("WDC_OP");
      }
      expect(admits(f, "has_tag")).toBe(false);
    }
  });

  it("an attacker-text literal over 128 bytes is WDC_LIMIT", () => {
    const { kind, f } = attacker[0] as { kind: EvidenceKind; f: FieldDef };
    expect(refused(rule({ over: "asset", kind, where: { eq: [f.name, "x".repeat(129)] } })).code).toBe("WDC_LIMIT");
  });
});

describe("WDC1 validator: limits", () => {
  const leaf: P = { eq: ["State.Name", "x"] };
  it("depth 4 passes and 5 is WDC_LIMIT", () => {
    expect(validatePredicate(chain(4), scopeOf(FIELD_TABLE, "ec2.instance") as never)).toMatchObject({
      ok: false,
      code: "WDC_FIELD",
    });
    const ok = (p: P) => validateRule(rule({ ...IMDS, where: p }), OPTS);
    const deep = (d: number): P => (d <= 1 ? IMDS.where : { not: deep(d - 1) });
    expect(ok(deep(4)).ok).toBe(true);
    expect(ok(deep(5))).toMatchObject({ ok: false, code: "WDC_LIMIT" });
    void leaf;
  });

  it("64 nodes pass and 65 are WDC_LIMIT, counted across where and join", () => {
    const wide = (n: number): P => ({ any: Array.from({ length: n }, () => IMDS.where) });
    // 1 + 15 + 1 + 15 + ... : four groups of 15 under one all is 1 + 4 * 16 = 65.
    const groups = (k: number, per: number): P => ({ all: Array.from({ length: k }, () => wide(per)) });
    expect(validateRule(rule({ ...IMDS, where: groups(3, 15) }), OPTS).ok).toBe(true); // 1 + 3 * 16 = 49
    expect(validateRule(rule({ ...IMDS, where: groups(4, 15) }), OPTS)).toMatchObject({ code: "WDC_LIMIT" });
    const withJoin = rule({
      ...IMDS,
      where: groups(3, 15),
      join: { via: "instance_role", where: wide(15), mode: "any" },
    });
    expect(validateRule(withJoin, OPTS)).toMatchObject({ code: "WDC_LIMIT" }); // 49 + 16 = 65
  });

  it("more than 16 children, a list over its cap, 17 calls and a body over 8 KiB are WDC_LIMIT", () => {
    expect(refused(rule({ ...IMDS, where: { any: Array.from({ length: 17 }, () => IMDS.where) } })).code).toBe(
      "WDC_LIMIT",
    );
    expect(
      refused(
        rule({ ...IMDS, where: { in: ["MetadataOptions.HttpTokens", Array.from({ length: 65 }, () => "optional")] } }),
      ).code,
    ).toBe("WDC_LIMIT");
    expect(
      refused(rule({ ...IMDS, where: { cidr_in: ["account", Array.from({ length: 33 }, () => "10.0.0.0/8")] } })).code,
    ).toBe("WDC_LIMIT");
    expect(
      refused(
        rule({
          over: "event",
          calls: Array.from({ length: 17 }, (_, i) => `iam.amazonaws.com|Call${i}`),
          where: { eq: ["read_only", false] },
        }),
      ).code,
    ).toBe("WDC_LIMIT");
    expect(refused(rule(IMDS, { what: "x".repeat(8200) })).code).toBe("WDC_LIMIT");
    expect(refused(rule(IMDS, { title: "x".repeat(81) })).code).toBe("WDC_LIMIT");
  });
});

describe("WDC1 needs", () => {
  it("equal the kinds of the fields a rule reads, for every field of every kind", () => {
    for (const [kind, fields] of Object.entries(FIELD_TABLE.kinds)) {
      for (const f of fields ?? []) {
        const op = (["eq", "exists", "is"] as const).find((o) => admits(f, o)) ?? "eq";
        const lit =
          f.type === "bool"
            ? true
            : f.type === "int" || f.type === "age_days"
              ? 1
              : f.type === "account"
                ? "123456789012"
                : f.type === "cidr"
                  ? "0.0.0.0/0"
                  : f.vocab === "region"
                    ? "us-east-1"
                    : (f.values?.[0] ?? "a");
        const where = (
          op === "exists"
            ? { exists: f.name }
            : op === "is"
              ? { is: [f.name, ["0123456789abcdef0123456789abcdef"]] }
              : { eq: [f.name, lit] }
        ) as P;
        const v = accepted(rule({ over: "asset", kind: kind as EvidenceKind, where }));
        expect(v.needs).toEqual([f.need]);
      }
    }
    for (const r of RELATIONS) {
      const v = accepted(
        rule({
          over: "asset",
          kind: r.from,
          where: { exists: "id" },
          join: { via: r.id, where: { exists: "id" }, mode: "none" },
        }),
      );
      expect(v.needs).toEqual([...new Set([r.from, r.to])].sort());
    }
  });
});
