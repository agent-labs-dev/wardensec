import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../../tools/cfn.js";
import { shippedTemplate } from "../../../tools/release/shipped.js";
import captured from "../__fixtures__/change-rows/executed.json" with { type: "json" };
import { verifiedWith } from "../__fixtures__/verified.js";
import { a02Plan } from "../a02.js";
import { applierCreates } from "./index.js";

// The applier change sets A02 verifies, against the signed template itself. A hand list once held 11 resources while the
// template made 13 (the fuse clock's boundary and role), so every fresh A02 stopped. This reads the template with the
// tools' own parser, apart from the product's, and fails on any resource or condition the two do not both see.

const SOURCE = readFileSync("infra/cloudformation/wardensec-applier.yaml");
const TEMPLATE = shippedTemplate(SOURCE);
const scope = { region: "us-east-1", account: "123456789012", partition: "aws" };

/** The template's resources, split by the one condition A02 knows: made at preparation, or turned on at activation. */
function independentSets() {
  const parsed = parseTemplate(SOURCE.toString("utf8"));
  const resources = parsed.Resources as Record<string, { Type: string; Condition?: unknown }>;
  const preparing = new Map<string, string>();
  const activating = new Map<string, string>();
  for (const [id, resource] of Object.entries(resources)) {
    if (resource.Condition === undefined) preparing.set(id, resource.Type);
    else if (resource.Condition === "ActivateApplier") activating.set(id, resource.Type);
    else throw new Error(`${id} carries condition ${String(resource.Condition)}, which A02's verifier does not model`);
  }
  return { preparing, activating };
}

const values = (hosting: string, version: string, reserve = "no", org = "") => ({
  InstallId: "abcd2345",
  DeploymentCustodianArn: "arn:aws:iam::123456789012:role/Admin",
  ApplierZipSha256: "a".repeat(64),
  Hosting: hosting,
  OrgId: org,
  ApplierReserveConcurrency: reserve,
  ApplierZipVersion: version,
});

const sorted = (m: ReadonlyMap<string, string> | null) => [...(m ?? new Map())].sort(([a], [b]) => a.localeCompare(b));

describe("the applier's expected change-set rows", () => {
  const { preparing, activating } = independentSets();

  it("names the fuse clock among what the template makes", () => {
    expect(preparing.get("FuseClockBoundary")).toBe("AWS::IAM::ManagedPolicy");
    expect(preparing.get("FuseClockRole")).toBe("AWS::IAM::Role");
    expect(activating.get("ApplierFunction")).toBe("AWS::Lambda::Function");
    expect(activating.get("FuseClockFunction")).toBe("AWS::Lambda::Function");
  });

  it.each([
    ["ecs", "no", ""],
    ["eks", "no", ""],
    ["ecs", "yes", "o-abcdefghij"],
    ["eks", "yes", "o-abcdefghij"],
  ])("matches the real template for %s hosting (reserve %s, org %s)", (hosting, reserve, org) => {
    expect(sorted(applierCreates(TEMPLATE, values(hosting, "", reserve, org), scope))).toEqual(sorted(preparing));
    expect(sorted(applierCreates(TEMPLATE, values(hosting, "v-1", reserve, org), scope))).toEqual(sorted(activating));
  });

  it("matches the provider's captured rows that the whole-walk tests replay", () => {
    const rows = (name: "applier-create" | "applier-activate") =>
      new Map(
        captured[name].flat().map(({ ResourceChange: r }) => {
          expect(r.Action).toBe("Add");
          return [r.LogicalResourceId, r.ResourceType] as const;
        }),
      );
    expect(sorted(rows("applier-create"))).toEqual(sorted(preparing));
    expect(sorted(rows("applier-activate"))).toEqual(sorted(activating));
  });

  it("refuses to guess when the template cannot be read or turns on nothing", () => {
    expect(applierCreates(new TextEncoder().encode("Resources: [\n"), values("ecs", ""), scope)).toBeNull();
    const plain = new TextEncoder().encode(
      'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n',
    );
    expect(applierCreates(plain, values("ecs", "v-1"), scope)).toBeNull();
    const unknown = new TextEncoder().encode(
      'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Condition: Other\n',
    );
    expect(applierCreates(unknown, values("ecs", ""), scope)).toBeNull();
  });
});

it.each(["eks", "ecs"])("approves exactly the create and activate resources for %s", (Hosting) => {
  const template = TEMPLATE;
  const files = new Map<string, Uint8Array>();
  for (const name of ["base", "base-sign-in", "base-deploy", "base-deploy-ecs", "boundaries", "release", "gate"])
    files.set(`wardensec-${name}.yaml`, Buffer.from("Resources: {}\n"));
  files.set("wardensec-applier.yaml", template);
  for (const name of ["gate", "applier"]) files.set(`wardensec-${name}.zip`, Buffer.from("PK archive"));
  const verified = verifiedWith(
    Object.fromEntries(Array.from(files, ([name, bytes]) => [name, { bytes, delivery: ["inline"] }])),
  );
  const principalArn = `arn:aws:iam::${scope.account}:role/Admin`;
  for (const generation of ["legacy", "V2"] as const) {
    const plan = a02Plan(
      verified,
      { ok: true, base: {}, gate: { Hosting }, applierReservation: "no", principalArn, notes: [] },
      { ...scope, generation, long: true, release: { verified, read: (name) => files.get(name) ?? null } },
    );
    if (!plan.ok) throw new Error(plan.unread);
    const args = {
      Hosting,
      DeployRoleSuffix: generation === "V2" ? "V2" : "",
      ApplierReserveConcurrency: "no",
      DeploymentCustodianArn: principalArn,
    };
    const create = applierCreates(template, { ...args, ApplierZipVersion: "" }, scope);
    const activate = applierCreates(template, { ...args, ApplierZipVersion: "stored-version" }, scope);
    expect(create?.size).toBe(17);
    expect([...(activate?.keys() ?? [])].sort()).toEqual(["ApplierFunction", "FuseClockFunction"]);
    const expected = new Map([...(create ?? []), ...(activate ?? [])]);
    const rows = plan.resourceIds.filter((id) => id.startsWith("wardensec-applier/"));
    expect(rows.sort()).toEqual([...expected.keys()].map((id) => `wardensec-applier/${id}`).sort());
    expect(plan.changes.resources).toMatchObject({
      "wardensec-applier.yaml": expect.arrayContaining(
        [...expected].map(([logicalId, type]) => expect.objectContaining({ logicalId, type })),
      ),
    });
  }
});
