// The address kind a clause reads (`TrailView`): a public IPv4 literal, a private IPv4 literal, any IPv6 literal, or
// not an address.

export type AddressKind = "ipv4_public" | "ipv4_private" | "ipv6" | "none";

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parseV4(s: string): number[] | null {
  const m = V4.exec(s);
  if (m === null) return null;
  const out: number[] = [];
  for (let i = 1; i <= 4; i++) {
    const octet = Number(m[i]);
    if (octet > 255) return null;
    out.push(octet);
  }
  return out;
}

function isV6(s: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || s.split("::").length > 2) return false;
  let text = s;
  const v4tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(text);
  if (v4tail !== null) {
    const tail = parseV4(v4tail[1] as string);
    if (tail === null) return false;
    text = `${text.slice(0, -(v4tail[1] as string).length)}0:0`;
  }
  const [head, tail] = text.split("::") as [string, string | undefined];
  const headGroups = head === "" ? [] : head.split(":");
  const tailGroups = tail === undefined || tail === "" ? [] : tail.split(":");
  const missing = 8 - headGroups.length - tailGroups.length;
  if (tail === undefined ? missing !== 0 : missing < 1) return false;
  return [...headGroups, ...tailGroups].every((g) => g.length > 0 && g.length <= 4 && /^[0-9a-fA-F]+$/.test(g));
}

// RFC 1918, CGNAT, link-local and loopback: the IPv4 half of src/normalise/ipclass.ts PRIVATE_SPACE.
function privateV4([a, b]: number[]): boolean {
  const x = a as number;
  const y = b as number;
  return (
    x === 10 ||
    (x === 172 && y >= 16 && y <= 31) ||
    (x === 192 && y === 168) ||
    (x === 100 && y >= 64 && y <= 127) ||
    (x === 169 && y === 254) ||
    x === 127
  );
}

/** The kind of a CloudTrail `sourceIPAddress` value (trimmed, as the normaliser reads it). */
export function addressKind(sourceIpAddress: string): AddressKind {
  const s = sourceIpAddress.trim();
  const v4 = parseV4(s);
  if (v4 !== null) return privateV4(v4) ? "ipv4_private" : "ipv4_public";
  if (s.includes(":") && isV6(s)) return "ipv6";
  return "none";
}
