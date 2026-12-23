import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { Act } from "../src/setup/act.js";
import { type ChangeRow, gateChanges } from "../src/setup/changeset.js";
import { buildCatalogue } from "./acts.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import { PLAN_TEMPLATES, type PlanTemplateName, ROOT } from "./plan.js";

// THE ATTESTATION HAS TO BE ABLE TO MOVE. `ReviewedCapabilities` is the record that a human read what a release may
// read, write, dial and receive before letting it run, and for most of an install's life it could not be changed at
// all. It was declared in three templates and referenced by nothing in any of them: no resource property, no
// condition, no output. A CloudFormation update whose only difference is a parameter nothing references produces
// zero resource changes, and CloudFormation refuses a zero-change update — "The submitted information didn't contain
// changes" from a change set, "No updates are to be performed" from update-stack. So on a stack that was otherwise
// current the recorded review stayed at whatever it was; it moved only by accident, when some other parameter
// happened to change in the same update. R3 compares that stale value against the release manifest, so it reported
// A04 NOT done for the life of the install, under a remedy that could not be carried out.
//
// The fix is that the hash rides a tag on the role each stack grants, and these are the two halves of it that can be
// checked without an AWS account: the parameter reaches a resource, and the act that submits the template declares
// that resource, so the change-set gate passes the update rather than stopping it as undeclared.

const PARAMETER = "ReviewedCapabilities";
const catalogue = buildCatalogue({ release: "v0.0.0-test" });

// A Ref to the parameter anywhere inside a value, in either spelling: `{"Ref": "ReviewedCapabilities"}` and Fn::Sub's
// `${ReviewedCapabilities}`, which is the same read written differently.
function reads(value: CfnValue): boolean {
  if (Array.isArray(value)) return value.some(reads);
  if (value === null || typeof value !== "object") return false;
  for (const [key, argument] of Object.entries(value)) {
    if (key === "Ref" && argument === PARAMETER) return true;
    if (key === "Fn::Sub") {
      const body = Array.isArray(argument) ? argument[0] : argument;
      if (typeof body === "string" && body.includes(`\${${PARAMETER}}`)) return true;
    }
    if (reads(argument)) return true;
  }
  return false;
}

function template(name: PlanTemplateName): CfnObject {
  const spec = PLAN_TEMPLATES.find((t) => t.name === name);
  if (spec === undefined) throw new Error(`no template named ${name}`);
  return parseTemplate(readFileSync(resolve(ROOT, spec.file), "utf8"));
}

// The logical ids whose own declaration reads the parameter. These are the resources CloudFormation compares when
// only the hash changes, and therefore the whole of what makes such an update a change set at all.
function carriers(t: CfnObject): string[] {
  const declared = (t.Resources ?? {}) as Record<string, CfnValue>;
  return Object.entries(declared)
    .filter(([, resource]) => reads(resource))
    .map(([logicalId]) => logicalId)
    .sort();
}

function actFor(id: string): Act {
  const act = catalogue.acts.find((a) => a.id === id);
  if (act === undefined) throw new Error(`no act ${id}`);
  // The catalogue this tool writes and the catalogue src/setup/catalogue.ts parses are the same object; only the
  // gate's parameter type says Act, and nothing below reads a field the two do not share.
  return act as unknown as Act;
}

describe("the capability attestation", () => {
  it("reaches a resource in every stack that records one", () => {
    // One assertion per template rather than a loop with a name in the message: which stack lost its carrier is the
    // whole of what a reader needs, and a red row on the live estate is how this was found the first time.
    expect(carriers(template("hub"))).toEqual(["HubRole"]);
    // the edge helper's role is gone; the signer's role is the one the edge keeps for the install's life.
    expect(carriers(template("edge"))).toEqual(["SignerRole"]);
    // The cluster stack has no checking function, so no role to carry the record, and R3 reads none from it: the cluster
    // stack takes no such parameter (below).
    expect(carriers(template("cluster"))).toEqual([]);
  });

  it("rides the identity each stack grants, not a resource invented to hold it", () => {
    // A dummy resource carrying the hash in its Metadata would make the change set non-empty just as well. It is on
    // these roles instead because they are what the manifest attests — the hub role is the first entry in
    // read.aws_roles — and because the scanner already reads a role's tags: GetAccountAuthorizationDetails returns
    // them and src/normalise/kinds.ts iam.role carries them into the snapshot, so the capability set a human signed
    // off on is in the scanner's own item stream with no new call and no new permission.
    for (const name of ["hub", "edge"] as const) {
      const t = template(name);
      for (const logicalId of carriers(t)) {
        const resource = ((t.Resources ?? {}) as Record<string, CfnObject>)[logicalId];
        expect(resource?.Type, `${name}.${logicalId}`).toBe("AWS::IAM::Role");
        // On the role's tags, which is a property AWS updates in place. A carrier the stack replaces would mean a
        // new role arn and a new set of Pod Identity and trust relationships every time somebody records a review.
        expect(reads(resource?.Properties ?? null), `${name}.${logicalId} properties`).toBe(true);
      }
    }
  });

  it("is neither taken nor recorded by the address stack, which is why it carries no tag", () => {
    // The address stack is the zone alone: it forwards no release values into a launch link, and R3 never reads it. It is named here so that the assertion above reads as a closed list rather than as three templates
    // somebody happened to think of.
    const address = template("address");
    expect(carriers(address)).toEqual([]);
    expect(JSON.stringify(address)).not.toContain(PARAMETER);
    // nor by the cluster stack, whose only role now is the node's.
    expect(JSON.stringify(template("cluster"))).not.toContain(PARAMETER);
  });

  it("is declared by the act that submits the template, so the change-set gate passes it", () => {
    // A resource AWS reports and the card did not predict prints NOT DECLARED and stops the act. The carriers are
    // ordinary resources of each template. This test checks that each carrier is declared as an Add.
    for (const [id, name] of [
      ["A10", "edge"],
      ["A06", "hub"],
    ] as const) {
      const declared = actFor(id).disclosure.changes;
      const ids = carriers(template(name));
      expect(ids.length, `${id} submits ${name}`).toBeGreaterThan(0);
      for (const logicalId of ids) {
        expect(
          declared.find((c) => c.logicalId === logicalId),
          `${id} declares ${logicalId}`,
        ).toEqual({ logicalId, type: "AWS::IAM::Role", action: "Add" });
      }
    }
  });

  it("passes the gate as the Modify AWS reports on a hub that already exists", () => {
    // What the operator meets when they re-run A06 to record a new review: one row, a tag change on a role the stack
    // already carries. A disclosure is built from a template and so always says Add; the gate reads a declared Add
    // as the Modify AWS reports for a resource that exists, which is what makes this an update and not a refusal.
    const act = actFor("A06");
    const logicalId = carriers(template("hub"))[0] as string;
    const rows: ChangeRow[] = [{ action: "Modify", logicalId, resourceType: "AWS::IAM::Role", replacement: "False" }];
    const gate = gateChanges(act, rows, { existingResources: new Set([logicalId]) });
    expect(gate.findings).toEqual([]);
    expect(gate.ok).toBe(true);
    expect(gate.matched).toHaveLength(1);
  });
});
