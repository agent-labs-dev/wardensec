import { describe, expect, it } from "vitest";
import { IDENTITY_ROWS } from "../src/footprint/identities.js";
import { ROLE_FACTS } from "../src/footprint/role-facts.generated.js";
import { generateRoleFacts, isReadAction } from "./role-facts.js";

// src/footprint/role-facts.generated.ts is what Where it lives and the console's Install pieces write their identity
// and stack rows from; it must be exactly what the released templates say today.

describe("the role facts", () => {
  it("are what tools/role-facts.ts reads off the released templates (npx tsx tools/role-facts.ts --write)", () => {
    expect(JSON.parse(JSON.stringify(ROLE_FACTS))).toEqual(generateRoleFacts());
  });

  it("class a call as a read only by its read verb", () => {
    for (const a of ["iam:GetRole", "ec2:Describe*", "s3:ListBucket", "apigateway:GET", "logs:StartQuery"])
      expect(isReadAction(a), a).toBe(true);
    for (const a of ["s3:PutObject", "sqs:ReceiveMessage", "sts:AssumeRole", "iam:TagRole"])
      expect(isReadAction(a), a).toBe(false);
  });

  it("leave the deploy role no unconditioned write, and name each of its window reads on its row", () => {
    expect(ROLE_FACTS.deploy.ecs.unconditioned_writes).toEqual([]);
    expect(ROLE_FACTS.deploy.eks.unconditioned_writes).toEqual([]);
    const deploy = IDENTITY_ROWS.find((r) => r.names.includes("Wardensec-Deploy"));
    for (const a of ROLE_FACTS.deploy.ecs.unconditioned_reads) expect(deploy?.read, a).toContain(a);
  });
});
