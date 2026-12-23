import type { DnsRecordType, PublicDns, DnsAnswer as RowAnswer } from "../install/checks/types.js";
import { PUBLIC_RESOLVERS as ROW_RESOLVERS } from "../install/dns.js";
import { type HttpsGet, nodeHttpsGet, ProbeError } from "../install/probe.js";
import {
  CONTROL_NAME,
  DNS_TIMEOUT_MS,
  DNS_TYPES,
  type DnsAnswer,
  type DnsClient,
  type DnsEnv,
  DnsUnreadable,
  decodeMessage,
  encodeMessage,
  normaliseName,
  PUBLIC_RESOLVERS,
  publicDnsEnv,
  RCODE_NAMES,
  seesPublicDns,
} from "../launch/dns.js";
import { HttpError, type ProxyEnv, proxyForUrl, type Response, request } from "../net/http.js";
import { raiseSetupRefusal } from "./refusal.js";

// DNS over HTTPS (RFC 8484) through this machine's proxy.

export const DOH_RESOLVERS = [{ host: "cloudflare-dns.com" }, { host: "dns.google" }] as const;
const DOH_HOSTS: ReadonlySet<string> = new Set(DOH_RESOLVERS.map((r) => r.host));
const MAX_ANSWER_BYTES = 64 * 1024;
const TIMEOUT: DnsAnswer = { rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] };

export type DohPost = (url: string, body: Uint8Array, timeoutMs: number) => Promise<Response>;

export function proxiedPost(env: ProxyEnv = process.env): DohPost {
  return (url, body, timeoutMs) =>
    request(
      url,
      {
        method: "POST",
        headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
        body,
        timeoutMs,
        maxBytes: MAX_ANSWER_BYTES,
      },
      env,
    );
}

export function dohDnsClient(post: DohPost = proxiedPost()): DnsClient {
  return {
    async query(name, type, server, opts) {
      if (!DOH_HOSTS.has(server.host)) throw new Error("DNS over HTTPS asks only cloudflare-dns.com and dns.google");
      const wanted = normaliseName(name);
      const query = encodeMessage({
        id: 0,
        qr: false,
        aa: false,
        tc: false,
        rd: true,
        ra: false,
        rcode: 0,
        questions: [{ name: wanted, type: DNS_TYPES[type] }],
        answers: [],
        authority: [],
        additional: [],
      });
      let res: Response;
      try {
        res = await post(`https://${server.host}/dns-query`, query, opts.timeoutMs ?? DNS_TIMEOUT_MS);
      } catch (e) {
        if (e instanceof HttpError) return TIMEOUT;
        throw e;
      }
      if (res.status !== 200) return TIMEOUT;
      try {
        const m = decodeMessage(res.body);
        const q = m.questions[0];
        if (!m.qr || q === undefined || q.name !== wanted || q.type !== DNS_TYPES[type]) return TIMEOUT;
        return {
          rcode: RCODE_NAMES[m.rcode] ?? "OTHER",
          authoritative: m.aa,
          answers: m.answers,
          authority: m.authority,
        };
      } catch {
        return TIMEOUT;
      }
    },
  };
}

export function httpsDnsEnv(post?: DohPost): DnsEnv {
  return { client: dohDnsClient(post), resolvers: DOH_RESOLVERS, via: "https" };
}

export const DNS_UNREADABLE_HERE = `this machine cannot read public DNS: ${PUBLIC_RESOLVERS.map((r) => r.host).join(" and ")} did not resolve ${CONTROL_NAME} over UDP port 53, and ${DOH_RESOLVERS.map((r) => r.host).join(" and ")} did not answer over HTTPS`;

export async function publicDnsFrom(
  opts: { udp?: DnsEnv; https?: DnsEnv | null } = {},
): Promise<DnsEnv | DnsUnreadable> {
  const udp = opts.udp ?? publicDnsEnv();
  if (await seesPublicDns(udp)) return udp;
  const https = opts.https === undefined ? httpsDnsEnv() : opts.https;
  if (https !== null && (await seesPublicDns(https))) return https;
  return new DnsUnreadable(DNS_UNREADABLE_HERE);
}

const ROW_DOH: Readonly<Record<string, string>> = { "1.1.1.1": "cloudflare-dns.com", "8.8.8.8": "dns.google" };

function rowValues(answer: DnsAnswer, name: string, type: DnsRecordType): string[] {
  const owner = normaliseName(name);
  const chained = type === "A" || type === "AAAA";
  const data = answer.answers.filter((r) => r.type === type && (chained || r.name === owner)).map((r) => r.data);
  if (type === "CAA") return data.sort();
  if (type === "SOA") return [...new Set(data.map((d) => normaliseName(d.split(" ")[0] ?? "")))].sort();
  return [...new Set(data.map(normaliseName))].sort();
}

export function rowsPublicDns(udp: PublicDns, post?: DohPost): PublicDns {
  const doh = dohDnsClient(post);
  let route: Promise<"udp" | "https"> | undefined;
  const decide = async (): Promise<"udp" | "https"> => {
    for (const server of ROW_RESOLVERS) {
      const a = await udp.query(CONTROL_NAME, "A", server);
      if (a.rcode === "NOERROR" && a.values.length > 0) return "udp";
    }
    return "https";
  };
  return {
    async query(name, type, server): Promise<RowAnswer> {
      route ??= decide();
      const host = ROW_DOH[server];
      if ((await route) === "udp" || host === undefined) return udp.query(name, type, server);
      const a = await doh.query(name, type, { host }, { recursive: true });
      const rcode = a.rcode === "OTHER" || a.rcode === "FORMERR" || a.rcode === "NOTIMP" ? "SERVFAIL" : a.rcode;
      const ttl = a.answers.filter((row) => row.type === type).map((row) => row.ttl);
      return {
        ...(type === "A" && ttl.length ? { ttl: Math.max(...ttl) } : {}),
        rcode,
        authoritative: a.authoritative,
        values: rcode === "NOERROR" ? rowValues(a, name, type) : [],
      };
    },
  };
}

const CODE = /^[A-Z][A-Z0-9_]{1,39}$/;

export function proxiedHttpsGet(env: ProxyEnv = process.env): HttpsGet {
  return async (opts) => {
    const url = `https://${opts.hostname}${opts.path}`;
    if (proxyForUrl(url, env) === null) return nodeHttpsGet(opts);
    try {
      const res = await request(
        url,
        {
          headers: { host: opts.host, accept: "text/html", "user-agent": "wardensec-install-probe" },
          timeoutMs: opts.timeoutMs,
          servername: opts.hostname,
        },
        env,
      );
      return { status: res.status, location: res.headers.location ?? null };
    } catch (e) {
      if (!(e instanceof HttpError)) throw new ProbeError("ERROR");
      if (e.code === "ProxyDenied") throw new ProbeError(raiseSetupRefusal("PROXY_DENIED", "APPROVED"));
      if (e.code === "Timeout") throw new ProbeError("ETIMEDOUT");
      const cause = (e.cause as { code?: unknown } | undefined)?.code;
      throw new ProbeError(typeof cause === "string" && CODE.test(cause) ? cause : "ERROR");
    }
  };
}
