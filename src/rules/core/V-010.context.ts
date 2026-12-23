import { z } from "zod";
import type { EvidenceRecord } from "../../model/index.js";

// The context that lowers V-010's administrator grade on a service role, named on the finding as `lowered_by`:
//   - deploy_service_trust: the role's trust admits only a deployment service (CloudFormation), the shape of a
//     deployment tool's default execution role. The grant stays reported; who can start a deployment with the role is
//     who holds it, so it is graded Medium, not High.

export const DEPLOY_SERVICES: ReadonlySet<string> = new Set(["cloudformation.amazonaws.com"]);

const Statement = z.looseObject({
  Effect: z.string().optional(),
  Principal: z
    .looseObject({
      Any: z.boolean().optional(),
      AWS: z.array(z.unknown()).optional(),
      Federated: z.array(z.unknown()).optional(),
      CanonicalUser: z.array(z.unknown()).optional(),
      Service: z.array(z.string()).optional(),
    })
    .optional(),
});
const Trust = z.looseObject({
  AssumeRolePolicyDocument: z.looseObject({ Statement: z.array(Statement).default([]) }).optional(),
});

/** Whether a role's trust admits only a deployment service: every Allow names only such services, and one does. */
export function deployServiceTrust(record: EvidenceRecord): boolean {
  if (record.kind !== "iam.role") return false;
  const t = Trust.safeParse(record.material);
  const allows = t.success
    ? (t.data.AssumeRolePolicyDocument?.Statement ?? []).filter((s) => s.Effect === "Allow")
    : [];
  if (allows.length === 0) return false;
  return allows.every((s) => {
    const p = s.Principal;
    if (p === undefined || p.Any === true) return false;
    if ((p.AWS?.length ?? 0) + (p.Federated?.length ?? 0) + (p.CanonicalUser?.length ?? 0) > 0) return false;
    const services = p.Service ?? [];
    return services.length > 0 && services.every((x) => DEPLOY_SERVICES.has(x));
  });
}
