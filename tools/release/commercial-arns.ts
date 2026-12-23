import { canonicalJson, type Json, parseTemplateStrict } from "../../src/release/canon.js";

const COMMERCIAL_ARNS = /^# @wardensec compact commercial arns$/m;
const PARTITION_ARN = ["arn:$", "{AWS::Partition}:"].join("");
const SUPPORTED = { "Fn::Contains": [["aws"], { Ref: "AWS::Partition" }] };

function object(value: Json | undefined): { [key: string]: Json } {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function normalizeArns(value: Json): Json {
  if (Array.isArray(value)) return value.map(normalizeArns);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, child]) => {
      if (key === "Fn::Sub" && typeof child === "string") return [key, child.replaceAll(PARTITION_ARN, "arn:aws:")];
      if (key === "Fn::Sub" && Array.isArray(child) && typeof child[0] === "string") {
        if (child[0].includes(PARTITION_ARN) && Object.hasOwn(object(child[1]), "AWS::Partition"))
          throw new Error("Compact ARN substitutions refuse a local partition binding");
        return [key, [child[0].replaceAll(PARTITION_ARN, "arn:aws:"), ...child.slice(1).map(normalizeArns)]];
      }
      return [key, normalizeArns(child)];
    }),
  );
}

/** Shorten ARN substitutions only in an administrator template that rejects every other partition. */
export function compactCommercialArns(source: string): string {
  if (!COMMERCIAL_ARNS.test(source)) return source;
  const original = parseTemplateStrict(Buffer.from(source));
  const rule = object(object(object(original).Rules).PartitionSupported);
  if (
    rule.RuleCondition !== undefined ||
    !Array.isArray(rule.Assertions) ||
    !rule.Assertions.some((row) => canonicalJson(object(row).Assert ?? null) === canonicalJson(SUPPORTED))
  )
    throw new Error("Compact ARN substitutions require an unconditional commercial partition rule");
  const packed = source.replaceAll(PARTITION_ARN, "arn:aws:");
  if (canonicalJson(parseTemplateStrict(Buffer.from(packed))) !== canonicalJson(normalizeArns(original)))
    throw new Error("Compact ARN substitutions changed a value outside Fn::Sub");
  return packed;
}
