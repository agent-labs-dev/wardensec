import { z } from "zod";

/** Shared EC2 response shapes for checking the customer rule at activation and removal. */
export const GroupId = z.string().regex(/^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
export const VpcId = z.string().regex(/^vpc-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
export const PeeringId = z.string().regex(/^pcx-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
export const OwnerId = z.string().regex(/^[0-9]{12}$/);
const permission = z.object({
  IpProtocol: z.string(),
  FromPort: z.number().int().optional(),
  ToPort: z.number().int().optional(),
  UserIdGroupPairs: z.array(
    z.object({
      GroupId,
      UserId: OwnerId.optional(),
      VpcId: VpcId.optional(),
      VpcPeeringConnectionId: PeeringId.optional(),
      PeeringStatus: z.string().optional(),
    }),
  ),
  IpRanges: z.array(z.object({ CidrIp: z.string() })).optional(),
  Ipv6Ranges: z.array(z.unknown()).optional(),
  PrefixListIds: z.array(z.unknown()).optional(),
});
export const GroupInventory = z.object({
  SecurityGroups: z.array(
    z.object({
      GroupId,
      VpcId,
      OwnerId,
      IpPermissions: z.array(permission),
      IpPermissionsEgress: z.array(permission),
      Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
    }),
  ),
});
export const exact443 = (rule: z.infer<typeof permission>) =>
  (rule.IpProtocol === "tcp" || rule.IpProtocol === "6") && rule.FromPort === 443 && rule.ToPort === 443;

export function referencedRules(g: z.infer<typeof GroupInventory>["SecurityGroups"][number], source: string) {
  return g.IpPermissions.flatMap((rule) =>
    rule.UserIdGroupPairs.filter((pair) => pair.GroupId === source).map((pair) => ({ pair, exact: exact443(rule) })),
  );
}
