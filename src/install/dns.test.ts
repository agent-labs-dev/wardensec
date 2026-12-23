import { describe, expect, it, vi } from "vitest";
import { type DnsClient, type DnsClientFactory, PUBLIC_RESOLVERS, publicDns, rcodeOf } from "./dns.js";

function client(overrides: Partial<DnsClient> = {}): DnsClient {
  const never = () => new Promise<never>(() => undefined);
  return {
    resolveNs: never,
    resolve4: never,
    resolve6: never,
    resolveCname: never,
    resolveCaa: never,
    resolveSoa: never,
    cancel: () => undefined,
    ...overrides,
  };
}

const coded = (code: string) => Object.assign(new Error(code), { code });

describe("publicDns", () => {
  it("asks only 1.1.1.1 and 8.8.8.8, refusing any other server before a client exists", async () => {
    const factory = vi.fn<DnsClientFactory>(() => client());
    const dns = publicDns({ client: factory });
    await expect(dns.query("wardensec.example.com", "NS", "10.0.0.2")).rejects.toThrow(
      /only 1\.1\.1\.1 and 8\.8\.8\.8/,
    );
    await expect(dns.query("ns-1.example.net", "NS", "ns-1.example.net")).rejects.toThrow();
    await expect(dns.query("not a name", "NS", "1.1.1.1")).rejects.toThrow(/not a DNS name/);
    expect(factory).not.toHaveBeenCalled();
    expect(PUBLIC_RESOLVERS).toEqual(["1.1.1.1", "8.8.8.8"]);
  });

  it("normalises answers so name-server sets compare as sets", async () => {
    const servers: string[] = [];
    const dns = publicDns({
      client: (server) => {
        servers.push(server);
        return client({
          resolveNs: () => Promise.resolve(["NS-4.awsdns-04.net.", "ns-1.awsdns-01.org", "ns-1.awsdns-01.org"]),
          resolveCaa: () =>
            Promise.resolve([
              { critical: 0, issue: "amazon.com" },
              { critical: 0, issuewild: ";" },
            ]),
          resolveSoa: () => Promise.resolve({ nsname: "ns-1.awsdns-01.org." }),
        });
      },
    });
    expect(await dns.query("Wardensec.Example.com.", "NS", "8.8.8.8")).toEqual({
      rcode: "NOERROR",
      authoritative: false,
      values: ["ns-1.awsdns-01.org", "ns-4.awsdns-04.net"],
    });
    expect((await dns.query("example.com", "CAA", "1.1.1.1")).values).toEqual([
      '0 issue "amazon.com"',
      '0 issuewild ";"',
    ]);
    expect((await dns.query("example.com", "SOA", "1.1.1.1")).values).toEqual(["ns-1.awsdns-01.org"]);
    expect(servers).toEqual(["8.8.8.8", "1.1.1.1", "1.1.1.1"]);
  });

  it("maps resolver errors onto rcodes: no data is an empty NOERROR, a missing name NXDOMAIN", async () => {
    expect(rcodeOf(coded("ENODATA"))).toBe("NOERROR");
    expect(rcodeOf(coded("ENOTFOUND"))).toBe("NXDOMAIN");
    expect(rcodeOf(coded("ESERVFAIL"))).toBe("SERVFAIL");
    expect(rcodeOf(coded("EREFUSED"))).toBe("REFUSED");
    expect(rcodeOf(coded("ETIMEOUT"))).toBe("TIMEOUT");
    expect(rcodeOf(new Error("odd"))).toBe("SERVFAIL");
    const dns = publicDns({ client: () => client({ resolve4: () => Promise.reject(coded("ENOTFOUND")) }) });
    expect(await dns.query("console.wardensec.example.com", "A", "1.1.1.1")).toEqual({
      rcode: "NXDOMAIN",
      authoritative: false,
      values: [],
    });
  });

  it("gives up after its timeout and cancels the query", async () => {
    const cancel = vi.fn();
    const dns = publicDns({ timeoutMs: 5, client: () => client({ cancel }) });
    expect((await dns.query("wardensec.example.com", "NS", "1.1.1.1")).rcode).toBe("TIMEOUT");
    expect(cancel).toHaveBeenCalled();
  });
});
