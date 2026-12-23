import { fileURLToPath } from "node:url";
import ts from "typescript";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { KIND_SPECS, type TrustedSpec } from "../../normalise/kinds.js";
import { ACCOUNT, OTHER_ACCOUNT } from "./estate.js";
import type { ReadDimension } from "./posture-dimensions.js";

// The evidence envelope deliberately gives material and volatile an open JSON type.
// Its concrete per-kind field types come from the normaliser's trusted field registry.
export function registeredDimensions(record: EvidenceRecord, visit: (read: ReadDimension) => void) {
  for (const field of KIND_SPECS[record.kind].fields) {
    if (field.cls !== "material" && field.cls !== "volatile") continue;
    const path = field.path.replaceAll("[]", "[0]");
    const suffixes = field.spec.t === "arn" ? ["", "_h"] : ["id", "named"].includes(field.spec.t) ? ["_h"] : [""];
    for (const suffix of suffixes) {
      const key = path.replace(/([^.[\]]+)(\[0\])?$/, `$1${suffix}$2`);
      visit({ eid: record.eid, kind: record.kind, path: `${field.cls}.${key}`, sample: sample(field.spec, suffix) });
    }
  }
}

function sample(spec: TrustedSpec, suffix: string): JsonValue {
  if (suffix === "_h") return "a".repeat(32);
  switch (spec.t) {
    case "bool":
      return true;
    case "number":
    case "int":
      return 1;
    case "timestamp":
      return "2024-01-01T00:00:00Z";
    case "enum":
      return spec.values[0] ?? "";
    case "account":
      return ACCOUNT;
    case "arn":
      return "arn:aws:iam::aws:policy/ReadOnlyAccess";
    case "policy":
      return { Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: ["*"] }] };
    default:
      return "fixture";
  }
}

// Enumerate declared properties of the inferred parser output, including nested and optional
// objects. No expression spelling or runtime access determines this set.
export function postureInputs() {
  const files = ["key-posture", "privilege"].map((name) =>
    fileURLToPath(new URL(`../iam/${name}.ts`, import.meta.url)),
  );
  files.push(fileURLToPath(new URL("../../model/receipt.ts", import.meta.url)));
  const program = ts.createProgram(files, { module: ts.ModuleKind.NodeNext, strict: true, skipLibCheck: true });
  const checker = program.getTypeChecker();
  const fields = new Map<string, JsonValue>();
  function collect(type: ts.Type, path: string) {
    const value = checker.getNonNullableType(type);
    if (checker.isArrayType(value)) {
      fields.set(path, []);
      const item = value.getNumberIndexType();
      if (item) collect(item, `${path}[0]`);
      return;
    }
    if (value.flags & ts.TypeFlags.Object) {
      fields.set(path, {});
      for (const prop of checker.getPropertiesOfType(value))
        collect(checker.getTypeOfSymbol(prop), `${path}.${prop.name}`);
      return;
    }
    const scalar = value.isUnion() ? value.types[0] : value;
    fields.set(
      path,
      scalar?.isLiteral() ? scalar.value.toString() : value.flags & ts.TypeFlags.BooleanLike ? true : "fixture",
    );
  }
  const schemas = new Map<string, string[]>([
    ["StoredCollectorReceipt", ["receipt/input"]],
    ["PrincipalMaterial", ["iam.user/material"]],
    ["GroupMaterial", ["iam.group/material"]],
    ["PolicyMaterial", ["iam.policy/material"]],
    ["UserVolatile", ["iam.user/volatile"]],
    ["AccessKeyMaterial", ["iam.access_key/material"]],
    ["AccessKeyVolatile", ["iam.access_key/volatile"]],
    ["ReportMaterial", ["iam.credential_report/material"]],
    ["ReportVolatile", ["iam.credential_report/volatile"]],
    [
      "Document",
      [
        "iam.user/material.UserPolicyList[0].PolicyDocument",
        "iam.group/material.GroupPolicyList[0].PolicyDocument",
        "iam.policy/material.PolicyVersionList[0].Document",
      ],
    ],
    ["Organization", ["orgs.organization/material"]],
    ["Scp", ["orgs.policy/material"]],
    ["Report", ["iam.credential_report/material"]],
  ]);
  for (const file of files) {
    const ast = program.getSourceFile(file);
    if (!ast) throw new Error(file);
    for (const stmt of ast.statements) {
      if (!ts.isVariableStatement(stmt)) continue;
      for (const decl of stmt.declarationList.declarations) {
        const name = decl.name.getText(ast);
        const paths = schemas.get(name);
        if (!paths) continue;
        schemas.delete(name);
        const output = checker.getTypeAtLocation(decl.name).getProperty("_output");
        if (!output) throw new Error(decl.name.getText(ast));
        for (const path of paths) collect(checker.getTypeOfSymbol(output), path);
      }
    }
  }
  if (schemas.size || !fields.size) throw new Error(`Missing posture types: ${[...schemas]}`);
  return [...fields]
    .filter(([key]) => key.includes(".") && key.split("/")[1]?.includes("."))
    .map(([key, sample]) => {
      const [kind, path] = key.split("/");
      if (!kind || !path) throw new Error(key);
      return { kind, path, sample };
    });
}

// The envelope is closed even though the two payload dictionaries are open. Each
// required property has a valid alternate; deleting required headers would only test parsing.
export function envelopeDimensions(r: EvidenceRecord) {
  const source = {
    account: r.source.account === ACCOUNT ? OTHER_ACCOUNT : ACCOUNT,
    api: "iam:GetUser",
    region: "us-west-2",
    page: 2,
    cluster: "example",
    request: { MaxItems: 2 },
    response_sha256: "a".repeat(64),
  } satisfies Required<EvidenceRecord["source"]>;
  const resource = { type: "AWS::IAM::Role", stable_id_h: "b".repeat(32), handle: "res-901" } satisfies Required<
    EvidenceRecord["resource"]
  >;
  const alternate = {
    eid: "e/9Qa2Ttz7Kx1m",
    ahash: "a".repeat(64),
    vhash: "b".repeat(64),
    kind: "ec2.instance",
    source,
    resource,
    observed_at: "2024-01-01T00:00:00Z",
    cluster_attribution: { cluster: "example", basis: "nodegroup" },
    material: {},
    volatile: {},
    untrusted: { "material.Path": "STR#1" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: "01J9Q6M7A2B3C4DEFGHJKMNPQR",
  } satisfies Required<EvidenceRecord>;
  return [
    ...Object.entries(alternate).map(([path, sample]) => ({ path, sample })),
    ...Object.entries(source).map(([key, sample]) => ({ path: `source.${key}`, sample })),
    ...Object.entries(resource).map(([key, sample]) => ({ path: `resource.${key}`, sample })),
  ].map((field) => ({ ...field, eid: r.eid, kind: r.kind }));
}

export function grantWitnesses(fields: ReturnType<typeof postureInputs>) {
  const sources = fields.flatMap(({ kind, path }) => {
    if (kind !== "iam.user" && kind !== "iam.group") return [];
    const match = /^material\.(\w+)\[0\]\.(PolicyDocument|PolicyArn)$/.exec(path);
    // PrincipalMaterial also parses roles, which cannot own a long-lived user key.
    if (!match || match[1] === "RolePolicyList") return [];
    return [`${kind}/${match[1]}`];
  });
  const combinations: string[][] = [[]];
  for (const source of sources) combinations.push(...combinations.map((set) => [...set, source]));
  return combinations.map((set) => {
    const has = (kind: string) => set.includes(kind);
    const inline = has("iam.user/UserPolicyList");
    const groupAdmin = has("iam.group/GroupPolicyList");
    const user = has("iam.user/AttachedManagedPolicies");
    const group = has("iam.group/AttachedManagedPolicies");
    if ([inline, groupAdmin, user, group].filter(Boolean).length !== set.length)
      throw new Error(`Unhandled grant source: ${set}`);
    return { inline, groupAdmin, managedAdmin: user || group, user: user ? [true] : [], group: group ? [true] : [] };
  });
}
