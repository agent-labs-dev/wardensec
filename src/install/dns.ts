import { Resolver } from "node:dns/promises";
import type { DnsAnswer, DnsRecordType, PublicDns } from "./checks/types.js";

// Public DNS as the internet sees it (R1): the setup responder asks 1.1.1.1 and 8.8.8.8 and nothing else, never the VPC
// resolver, whose private zones could answer differently from what a visitor's browser gets. A question naming any
// other server is refused before a packet leaves.

export const PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"] as const;
export const DNS_TIMEOUT_MS = 2000;
export const CONTROL_HOST = "aws.amazon.com";

export function answerWords(answer: DnsAnswer, empty = "no address") {
  const shown: string[] = [];
  for (const value of answer.values) {
    if ([...shown, value].join(", ").length > 55) break;
    shown.push(value);
  }
  const cut = answer.values.length - shown.length;
  return `${answer.rcode} (${shown.join(", ") || (cut ? "" : empty)}${cut ? ` +${cut} more` : ""})`;
}

interface CaaAnswer {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
}

export interface DnsClient {
  resolveNs(name: string): Promise<string[]>;
  resolve4WithTtl?(name: string): Promise<{ address: string; ttl: number }[]>;
  resolve4(name: string): Promise<string[]>;
  resolve6(name: string): Promise<string[]>;
  resolveCname(name: string): Promise<string[]>;
  resolveCaa(name: string): Promise<CaaAnswer[]>;
  resolveSoa(name: string): Promise<{ nsname: string }>;
  cancel(): void;
}

export type DnsClientFactory = (server: string, timeoutMs: number) => DnsClient;

const nodeClient: DnsClientFactory = (server, timeoutMs) => {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  resolver.setServers([server]);
  return Object.assign(resolver, { resolve4WithTtl: (name: string) => resolver.resolve4(name, { ttl: true }) });
};

const NAME = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function normalise(values: readonly string[]): string[] {
  return [...new Set(values.map((v) => v.trim().toLowerCase().replace(/\.$/, "")))].sort();
}

async function ask(client: DnsClient, name: string, type: DnsRecordType): Promise<string[]> {
  switch (type) {
    case "NS":
      return normalise(await client.resolveNs(name));
    case "A":
      return normalise(await client.resolve4(name));
    case "AAAA":
      return normalise(await client.resolve6(name));
    case "CNAME":
      return normalise(await client.resolveCname(name));
    case "CAA":
      return (await client.resolveCaa(name))
        .map((r) => {
          const [tag, value] =
            r.issue !== undefined
              ? ["issue", r.issue]
              : r.issuewild !== undefined
                ? ["issuewild", r.issuewild]
                : ["iodef", r.iodef ?? ""];
          return `${r.critical} ${tag} "${value}"`;
        })
        .sort();
    case "SOA":
      return normalise([(await client.resolveSoa(name)).nsname]);
  }
}

// c-ares error codes (node:dns) onto the rcodes a check reasons about. No data at an existing name is NOERROR.
export function rcodeOf(e: unknown): DnsAnswer["rcode"] {
  const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : undefined;
  switch (code) {
    case "ENODATA":
      return "NOERROR";
    case "ENOTFOUND":
      return "NXDOMAIN";
    case "EREFUSED":
    case "ECONNREFUSED":
      return "REFUSED";
    case "ETIMEOUT":
    case "ECANCELLED":
      return "TIMEOUT";
    default:
      return "SERVFAIL";
  }
}

export function publicDns(opts: { client?: DnsClientFactory; timeoutMs?: number } = {}): PublicDns {
  const factory = opts.client ?? nodeClient;
  const timeoutMs = opts.timeoutMs ?? DNS_TIMEOUT_MS;
  return {
    async query(name: string, type: DnsRecordType, server: string): Promise<DnsAnswer> {
      if (!(PUBLIC_RESOLVERS as readonly string[]).includes(server)) {
        throw new Error("the setup page asks only 1.1.1.1 and 8.8.8.8");
      }
      const host = name.trim().toLowerCase().replace(/\.$/, "");
      if (!NAME.test(host)) throw new Error("not a DNS name");
      const client = factory(server, timeoutMs);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          client.cancel();
          reject(Object.assign(new Error("dns timeout"), { code: "ETIMEOUT" }));
        }, timeoutMs + 500);
      });
      try {
        if (type === "A" && client.resolve4WithTtl) {
          const rows = await Promise.race([client.resolve4WithTtl(host), late]);
          return {
            rcode: "NOERROR",
            authoritative: false,
            values: normalise(rows.map((r) => r.address)),
            ...(rows.length ? { ttl: Math.max(...rows.map((r) => r.ttl)) } : {}),
          };
        }
        const values = await Promise.race([ask(client, host, type), late]);
        return { rcode: "NOERROR", authoritative: false, values };
      } catch (e) {
        return { rcode: rcodeOf(e), authoritative: false, values: [] };
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
