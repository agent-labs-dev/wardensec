interface Permission {
  IpProtocol?: string | undefined;
  FromPort?: number | undefined;
  ToPort?: number | undefined;
  IpRanges: readonly { CidrIp?: string | undefined }[];
  Ipv6Ranges: readonly { CidrIpv6?: string | undefined }[];
}

interface Witness {
  prefix: string;
  field: string;
}

interface Ingress {
  v4: boolean;
  v6: boolean;
  fields: string[];
}

// A pair of half ranges is evidence only when both grant the same protocol and ports.
// Preserve the path of each contributing range even when the two arrive as separate permissions.
export function worldPermissions(permissions: readonly Permission[]) {
  const grants = new Map<string, { permission: Permission; ranges: Map<string, Witness> }>();
  for (const [index, p] of permissions.entries()) {
    const proto = p.IpProtocol === "6" ? "tcp" : p.IpProtocol === "17" ? "udp" : p.IpProtocol;
    const key = `${proto}:${p.FromPort}:${p.ToPort}`;
    const grant = grants.get(key) ?? { permission: p, ranges: new Map<string, Witness>() };
    grants.set(key, grant);
    const prefix = `material.IpPermissions[${index}]`;
    for (const [i, { CidrIp }] of p.IpRanges.entries())
      if (CidrIp && !grant.ranges.has(CidrIp))
        grant.ranges.set(CidrIp, { prefix, field: `${prefix}.IpRanges[${i}].CidrIp` });
    for (const [i, { CidrIpv6 }] of p.Ipv6Ranges.entries())
      if (CidrIpv6 && !grant.ranges.has(CidrIpv6))
        grant.ranges.set(CidrIpv6, { prefix, field: `${prefix}.Ipv6Ranges[${i}].CidrIpv6` });
  }
  const out: (Ingress & { permission: Permission })[] = [];
  for (const { permission, ranges } of grants.values()) {
    const witnesses = (whole: string, low: string, high: string) => {
      const world = ranges.get(whole);
      if (world) return [world];
      const a = ranges.get(low);
      const b = ranges.get(high);
      return a && b ? [a, b] : [];
    };
    const v4 = witnesses("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1");
    const v6 = witnesses("::/0", "::/1", "8000::/1");
    const proof = [...v4, ...v6];
    if (proof.length === 0) continue;
    const fields = proof.map((w) => w.field);
    const prefixes = new Set(proof.map((w) => w.prefix));
    for (const prefix of prefixes) fields.push(`${prefix}.IpProtocol`, `${prefix}.FromPort`, `${prefix}.ToPort`);
    out.push({ permission, v4: v4.length > 0, v6: v6.length > 0, fields });
  }
  return out;
}

// One witness per address family, followed by the fields watched across permissions.
export function ingressFields(rules: readonly Ingress[], watched: readonly string[]) {
  const first = new Set([rules.find((r) => r.v4), rules.find((r) => r.v6)]);
  return [...new Set([...first].flatMap((r) => r?.fields ?? []).concat(watched))];
}
