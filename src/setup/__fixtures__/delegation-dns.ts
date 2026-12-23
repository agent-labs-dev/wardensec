import type { DnsAnswer, DnsEnv, DnsRecord } from "../../launch/dns.js";

export const FIXTURE_DNS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"];
export type DelegationDnsMode = "timeout" | "disagree" | "no-parent" | "referral" | "one-silent" | "no-address";
export const PARENT = "example.com";
export const RESOLVER = "192.0.2.1";
export const nsAddress = (ns: string) => `192.0.2.${53 + FIXTURE_DNS.indexOf(ns)}`;

const answer = (answers: DnsRecord[], authority: DnsRecord[] = [], authoritative = false): DnsAnswer => ({
  rcode: "NOERROR",
  authoritative,
  answers,
  authority,
});

// The machine's resolvers answer recursively; the parent's name servers answer on port 53 only in some modes.
export function delegationDns(mode: DelegationDnsMode) {
  const asked: { name: string; type: string; host: string; recursive: boolean }[] = [];
  const reply = (name: string, type: string, host: string, recursive: boolean): DnsAnswer => {
    asked.push({ name, type, host, recursive });
    if (recursive) {
      if (mode !== "no-parent" && type === "NS" && name === PARENT)
        return answer(FIXTURE_DNS.map((data) => ({ name, type: "NS", data, ttl: 172800 })));
      if (mode !== "no-address" && type === "A" && FIXTURE_DNS.includes(name))
        return answer([{ name, type: "A", data: nsAddress(name), ttl: 60 }]);
      return answer([]);
    }
    if (mode === "timeout" || (mode === "one-silent" && host === nsAddress(FIXTURE_DNS[3] ?? "")))
      return { rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] };
    const label = mode === "disagree" && host === nsAddress(FIXTURE_DNS[3] ?? "") ? "other" : "ns";
    return answer(
      [],
      ["a", "b"].map((n) => ({ name, type: "NS", data: `${label}-${n}.example.com`, ttl: 172800 })),
    );
  };
  const env: DnsEnv = {
    resolvers: [{ host: RESOLVER }],
    client: { query: (name, type, server, opts) => Promise.resolve(reply(name, type, server.host, opts.recursive)) },
  };
  return { env, asked };
}
