import { describe, expect, it } from "vitest";
import type { DnsAnswer, PublicDns } from "../install/checks/types.js";
import { DNS_TYPES, type DnsType, decodeMessage, encodeMessage } from "../launch/dns.js";
import { type DohPost, dohDnsClient, rowsPublicDns } from "./doh.js";

const NS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk"];

function udp(answer: (name: string) => DnsAnswer): PublicDns & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    query: (name, type, server) => {
      asked.push(`${name} ${type} ${server}`);
      return Promise.resolve(answer(name));
    },
  };
}

function post(): DohPost & { urls: string[] } {
  const urls: string[] = [];
  const names = new Map<number, DnsType>(Object.entries(DNS_TYPES).map(([k, v]) => [v, k as DnsType]));
  const fn = ((url: string, body: Uint8Array) => {
    urls.push(url);
    const q = decodeMessage(Buffer.from(body));
    const asked = q.questions[0];
    const ns = asked !== undefined && names.get(asked.type) === "NS" && asked.name === "wardensec.example.com";
    const reply = encodeMessage({
      ...q,
      qr: true,
      answers: ns ? NS.map((data) => ({ name: "wardensec.example.com", type: "NS" as const, ttl: 60, data })) : [],
      rcode: ns ? 0 : 3,
    });
    return Promise.resolve({ status: 200, headers: {}, body: reply });
  }) as unknown as DohPost & { urls: string[] };
  fn.urls = urls;
  return fn;
}

describe("the checklist's public DNS from this machine", () => {
  it("asks the same two operators over HTTPS when UDP answers NXDOMAIN even for aws.amazon.com", async () => {
    const dead = udp(() => ({ rcode: "NXDOMAIN", authoritative: false, values: [] }));
    const doh = post();
    const dns = rowsPublicDns(dead, doh);
    const answer = await dns.query("wardensec.example.com", "NS", "8.8.8.8");
    expect(answer).toEqual({ rcode: "NOERROR", authoritative: false, values: [...NS].sort() });
    expect(doh.urls).toEqual(["https://dns.google/dns-query"]);
    expect(dead.asked).toEqual(["aws.amazon.com A 1.1.1.1", "aws.amazon.com A 8.8.8.8"]);
  });

  it("stays on UDP when it resolves the control name", async () => {
    const live = udp(() => ({ rcode: "NOERROR", authoritative: false, values: ["192.0.2.1"] }));
    const doh = post();
    await rowsPublicDns(live, doh).query("wardensec.example.com", "NS", "1.1.1.1");
    expect(doh.urls).toEqual([]);
  });

  it("asks no host but the two resolvers", async () => {
    await expect(
      dohDnsClient(post()).query("example.com", "A", { host: "evil.example.net" }, { recursive: true }),
    ).rejects.toThrow("cloudflare-dns.com and dns.google");
  });
});
