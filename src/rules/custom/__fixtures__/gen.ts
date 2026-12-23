import type { EvidenceKind } from "../../../model/evidence.js";
import type { Rand } from "../../../testing/rng.js";
import { FIELD_TABLE, type FieldDef } from "../fields.js";
import { RELATIONS } from "../relations.js";
import type { P, Wdc1Rule } from "../types.js";
import { admits } from "../validate.js";
import { rule } from "./estate.js";

// Generated WDC1 rules for property tests: predicates over a kind's own fields, with or without a declared join.

const KINDS: EvidenceKind[] = [
  "ec2.instance",
  "iam.role",
  "iam.user",
  "iam.access_key",
  "s3.bucket",
  "kms.key",
  "ec2.security_group",
];

function literalFor(f: FieldDef, rand: Rand): unknown {
  switch (f.type) {
    case "bool":
      return rand.chance(0.5);
    case "int":
    case "age_days":
      return rand.int(0, 400);
    case "account":
      return rand.pick(["123456789012", "210987654321"]);
    case "cidr":
      return rand.pick(["0.0.0.0/0", "10.0.0.0/8"]);
    case "enum":
      return f.vocab === "region" ? rand.pick(["us-east-1", "global"]) : rand.pick(f.values ?? ["x"]);
    default:
      return rand.pick(["app-1", "bucket-2", "group-0"]);
  }
}

function atomFor(fields: readonly FieldDef[], rand: Rand): P {
  const f = rand.pick(fields);
  const ops = ["eq", "ne", "in", "exists", "lt", "ge"].filter((o) => admits(f, o));
  if (ops.length === 0) return { exists: "id" };
  const op = rand.pick(ops);
  if (op === "exists") return { exists: f.name };
  if (op === "in") return { in: [f.name, [literalFor(f, rand), literalFor(f, rand)]] } as P;
  if (op === "lt" || op === "ge") return { [op]: [f.name, rand.int(0, 400)] } as P;
  return { [op]: [f.name, literalFor(f, rand)] } as P;
}

export function predicateFor(fields: readonly FieldDef[], rand: Rand, depth = 3): P {
  if (depth <= 1 || rand.chance(0.35)) return atomFor(fields, rand);
  const k = rand.int(1, 4);
  const op = rand.pick(["all", "any", "not"] as const);
  if (op === "not") return { not: predicateFor(fields, rand, depth - 1) };
  return { [op]: Array.from({ length: k }, () => predicateFor(fields, rand, depth - 1)) } as P;
}

export function assetRuleFor(rand: Rand): Wdc1Rule {
  const useJoin = rand.chance(0.5);
  const rel = rand.pick(RELATIONS);
  const kind = useJoin ? rel.from : rand.pick(KINDS);
  const fields = FIELD_TABLE.kinds[kind] ?? [];
  const where = predicateFor(fields, rand);
  return rule(
    useJoin
      ? {
          over: "asset",
          kind,
          where,
          join: {
            via: rel.id,
            where: predicateFor(FIELD_TABLE.kinds[rel.to] ?? [], rand),
            mode: rand.pick(["any", "none"] as const),
          },
        }
      : { over: "asset", kind, where },
  );
}
