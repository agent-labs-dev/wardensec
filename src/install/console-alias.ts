import { isDeepStrictEqual } from "node:util";
import { z } from "zod";

export const AddressRecord = z.looseObject({
  Name: z.string(),
  Type: z.string(),
  AliasTarget: z.looseObject({ DNSName: z.string() }).optional(),
});

const dnsName = (name: string) => name.toLowerCase().replace(/\.$/, "");

export function matchesEndpointAlias(
  record: z.infer<typeof AddressRecord>,
  name: string,
  target: string,
  zone: string,
) {
  if (!record.AliasTarget) return false;
  return isDeepStrictEqual(
    {
      ...record,
      Name: dnsName(record.Name),
      AliasTarget: { ...record.AliasTarget, DNSName: dnsName(record.AliasTarget.DNSName) },
    },
    {
      Name: dnsName(name),
      Type: "A",
      AliasTarget: { DNSName: dnsName(target), HostedZoneId: zone, EvaluateTargetHealth: false },
    },
  );
}
