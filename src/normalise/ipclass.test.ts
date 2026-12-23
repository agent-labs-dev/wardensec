import { describe, expect, it } from "vitest";
import { IpClassifier, inCidr, isPrivateAddress, netPrefix, parseCidr, parseIp } from "./ipclass.js";

describe("ip parsing", () => {
  it("parses v4, v6 (compressed, embedded v4) and CIDRs", () => {
    expect(parseIp("192.0.2.1")).toEqual({ v: 4, n: 3221225985n });
    expect(parseIp("::1")).toEqual({ v: 6, n: 1n });
    expect(parseIp("2001:db8::")).toEqual({ v: 6, n: 0x20010db8n << 96n });
    expect(parseIp("::ffff:192.0.2.1")?.n).toBe((0xffffn << 32n) | 3221225985n);
    expect(parseCidr("10.0.0.0/8")).toEqual({ v: 4, n: 10n << 24n, bits: 8 });
    expect(parseCidr("2001:db8::/32")).toEqual({ v: 6, n: 0x20010db8n << 96n, bits: 32 });
    // A bare address is a host route.
    expect(parseCidr("203.0.113.9")?.bits).toBe(32);
  });

  it("names the /24 or /48 an address sits in, and nothing for a non-address", () => {
    expect(netPrefix("203.0.113.77")).toBe("203.0.113.0/24");
    expect(netPrefix(" 10.0.200.1 ")).toBe("10.0.200.0/24");
    expect(netPrefix("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1::/48");
    expect(netPrefix("2600:1f18::1")).toBe("2600:1f18:0::/48");
    expect(netPrefix("cloudformation.amazonaws.com")).toBeNull();
    expect(netPrefix("AWS Internal")).toBeNull();
  });

  it("requires a decimal prefix after the slash and keeps explicit zero routes", () => {
    for (const address of ["203.0.113.10", "2001:db8::1"]) {
      for (const prefix of ["", " ", "0 ", "+0", "-0", "00", "0x0", "1e1", "2.0", "/0"]) {
        expect(parseCidr(`${address}/${prefix}`), prefix).toBeNull();
      }
      expect(parseCidr(`${address}/0`)).toMatchObject({ bits: 0, n: 0n });
    }
  });

  it("rejects malformed input", () => {
    for (const bad of ["256.1.1.1", "1.2.3", "abc", "1:2:3:4:5:6:7:8:9", ":::", "10.0.0.0/33", "2001:db8::/129", ""]) {
      expect(parseCidr(bad), bad).toBeNull();
    }
  });

  it("matches membership by prefix, never across families", () => {
    const v4 = parseCidr("10.1.0.0/16");
    const v6 = parseCidr("2001:db8::/32");
    if (v4 === null || v6 === null) throw new Error("fixture");
    expect(inCidr({ v: 4, n: parseIp("10.1.200.7")?.n ?? 0n }, v4)).toBe(true);
    expect(inCidr({ v: 4, n: parseIp("10.2.0.1")?.n ?? 0n }, v4)).toBe(false);
    expect(inCidr({ v: 6, n: parseIp("2001:db8:1::5")?.n ?? 0n }, v6)).toBe(true);
    expect(inCidr({ v: 6, n: parseIp("::ffff:10.1.0.1")?.n ?? 0n }, v4)).toBe(false);
  });
});

describe("isPrivateAddress", () => {
  it("names private, CGNAT, link-local, loopback and ULA space, and nothing public", () => {
    const priv = [
      "10.0.3.149",
      "172.20.0.1",
      "192.168.1.9",
      "100.64.0.7",
      "169.254.170.23",
      "127.0.0.1",
      "fd12:3456::7",
      "fe80::1",
    ];
    for (const ip of priv) expect(isPrivateAddress(ip), ip).toBe(true);
    for (const ip of ["3.248.100.100", "203.0.113.9", "2600:1f18::1", "not-an-address"]) {
      expect(isPrivateAddress(ip), ip).toBe(false);
    }
  });
});

describe("IpClassifier", () => {
  const c = IpClassifier.from(
    ["198.51.100.0/24"],
    ["203.0.113.9"],
    ["203.0.113.77", "2001:db8:aa::1"],
    ["vpce-0abc"],
    ["203.0.113.128/25", "2001:db8:bb::/48", "3.0.0.0/8"],
  );

  it("a Tor exit is tor_exit and a listed address is known_bad, before AWS's ranges; the environment's own egress first", () => {
    const f = new IpClassifier(["203.0.113.0/24"], ["3.248.0.0/16"], ["192.0.2.10", "3.248.5.5"], ["198.51.100.0/24"]);
    expect(f.classify("192.0.2.10")).toBe("tor_exit");
    expect(f.classify("198.51.100.77")).toBe("known_bad");
    // A listed address inside AWS's ranges is on the list, not "AWS-hosted compute somewhere".
    expect(f.classify("3.248.5.5")).toBe("tor_exit");
    expect(f.classify("3.248.9.9")).toBe("aws_cloud");
    expect(f.classify("192.0.2.11")).toBe("unknown");
    expect(f.torExitSize).toBe(2);
    expect(f.knownBadSize).toBe(1);
    // own egress on a blocklist: the estate's own address is still the estate's own (the feeds never fire on it).
    const own = new IpClassifier(["198.51.100.0/24"], [], [], ["198.51.100.0/24"]);
    expect(own.classify("198.51.100.5")).toBe("org_egress");
    const bad = new IpClassifier([], [], ["not-an-address"], []);
    expect(bad.rejected).toEqual(["not-an-address"]);
  });

  it("an address inside AWS's published ranges but outside the estate's egress is aws_cloud, never unknown", () => {
    expect(c.classify("203.0.113.200")).toBe("aws_cloud");
    expect(c.classify("2001:db8:bb:1::9")).toBe("aws_cloud");
    expect(c.classify("3.248.100.100")).toBe("aws_cloud");
    // The estate's own egress wins over the AWS range it sits inside.
    expect(IpClassifier.from(["3.248.100.100"], [], [], [], ["3.0.0.0/8"]).classify("3.248.100.100")).toBe(
      "org_egress",
    );
    expect(c.classify("203.0.113.10")).toBe("unknown");
    expect(c.awsCloudSize).toBe(3);
  });

  it("a call through one of the estate's own VPC endpoints is org_egress; through any other endpoint it is unknown", () => {
    expect(c.classify("10.0.12.7", undefined, "vpce-0abc")).toBe("org_egress");
    expect(c.classify("10.0.12.7", undefined, "vpce-0def")).toBe("unknown");
    expect(c.classify("10.0.12.7")).toBe("unknown");
    expect(c.endpoints).toBe(1);
  });

  it("classifies the configured NAT/EIP inventory as org_egress and everything else unknown", () => {
    expect(c.classify("198.51.100.42")).toBe("org_egress");
    expect(c.classify("203.0.113.9")).toBe("org_egress");
    expect(c.classify("203.0.113.77")).toBe("org_egress");
    expect(c.classify("2001:db8:aa::1")).toBe("org_egress");
    expect(c.classify("203.0.113.10")).toBe("unknown");
    expect(c.classify("192.0.2.200")).toBe("unknown");
    expect(c.size).toBe(4);
  });

  it("classifies service-principal sources as aws_service, by shape or invokedBy, never by a name lookup", () => {
    expect(c.classify("cloudformation.amazonaws.com")).toBe("aws_service");
    expect(c.classify("AWS Internal")).toBe("aws_service");
    expect(c.classify("eks.amazonaws.com", "eks.amazonaws.com")).toBe("aws_service");
    // A real address stays an address even when invokedBy is set.
    expect(c.classify("192.0.2.200", "lambda.amazonaws.com")).toBe("unknown");
    expect(c.classify("evil.example.com")).toBe("unknown");
    expect(c.classify("")).toBe("unknown");
  });

  it("reports inventory entries that do not parse instead of narrowing silently", () => {
    const bad = new IpClassifier(["10.0.0.0/8", "not-an-ip", "300.1.1.1"]);
    expect(bad.rejected).toEqual(["not-an-ip", "300.1.1.1"]);
    expect(bad.size).toBe(1);
  });
});
