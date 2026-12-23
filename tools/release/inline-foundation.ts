import { canonicalJson, type Json, parseTemplateStrict } from "../../src/release/canon.js";

// Keep logical IDs and parameter declarations on their own lines for the signed inventory reader.
// Compact only the distribution copy. The editable CloudFormation templates retain block formatting.
/** One string as the packer writes it inside a flow collection: plain only where YAML 1.1 reads it back unchanged. */
export function flowScalar(s: string): string {
  if (
    // No `?`: YAML 1.1 parsers, CloudFormation's among them, end a plain scalar at `?` inside a flow collection.
    /^[A-Za-z_][-A-Za-z0-9_./:*+=]*$/.test(s) &&
    !/^(?:true|false|yes|no|on|off|null|y|n)$/i.test(s) &&
    !s.endsWith(":")
  )
    return s;
  const double = JSON.stringify(s),
    single = "'" + s.replaceAll("'", "''") + "'";
  return !Array.from(s).some((c) => c.charCodeAt(0) < 32) && single.length < double.length ? single : double;
}
const shortTags = new Set([
  "Ref",
  "Fn::And",
  "Fn::Equals",
  "Fn::Not",
  "Fn::Or",
  "Fn::GetAtt",
  "Fn::Sub",
  "Fn::Select",
  "Fn::Join",
  "Fn::Base64",
  "Fn::FindInMap",
  "Fn::If",
  "Fn::Split",
  "Fn::ImportValue",
]);
function flow(value: Json): string {
  if (typeof value === "string") return flowScalar(value);
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(flow).join(",") + "]";
  const pairs = Object.entries(value);
  if (pairs.length === 1) {
    const [k, v] = pairs[0] as [string, Json];
    if (shortTags.has(k)) {
      const tag = k === "Ref" ? k : k.slice(4);
      const child =
        tag === "GetAtt" && Array.isArray(v) && v.length === 2 && v.every((x) => typeof x === "string")
          ? v.join(".")
          : v;
      return "!" + tag + " " + flow(child);
    }
  }
  return "{" + pairs.map(([k, v]) => flowScalar(k) + ": " + flow(v)).join(",") + "}";
}
export function packFoundationTemplate(source: Uint8Array): Buffer {
  const original = parseTemplateStrict(source);
  const rules = original && typeof original === "object" && !Array.isArray(original) ? original.Rules : undefined;
  const rule = rules && typeof rules === "object" && !Array.isArray(rules) ? rules.PartitionSupported : undefined;
  const valid =
    rule &&
    typeof rule === "object" &&
    !Array.isArray(rule) &&
    !("RuleCondition" in rule) &&
    Array.isArray(rule.Assertions) &&
    rule.Assertions.some(
      (a) =>
        a &&
        typeof a === "object" &&
        !Array.isArray(a) &&
        canonicalJson(a.Assert ?? null) === '{"Fn::Contains":[["aws"],{"Ref":"AWS::Partition"}]}',
    );
  if (!valid) throw new Error("Inline foundation must enforce its supported partition");
  const doc = original;
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("Invalid administrator template");
  const body =
    Object.entries(doc)
      .map(([key, value]) =>
        value !== null && typeof value === "object" && !Array.isArray(value)
          ? key +
            ":\n" +
            Object.entries(value)
              .map(([name, v]) => "  " + flowScalar(name) + ": " + flow(v))
              .join("\n")
          : key + ": " + flow(value),
      )
      .join("\n") + "\n";
  const result = Buffer.from(body);
  if (canonicalJson(parseTemplateStrict(result)) !== canonicalJson(doc))
    throw new Error("Administrator template changed during formatting");
  return result;
}
