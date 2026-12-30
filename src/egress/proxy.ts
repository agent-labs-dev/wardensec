// The egress proxy: the one way Warden's pods reach a host outside the cluster that no VPC
// endpoint serves. It is CONNECT-only: a client asks for `CONNECT host:443`, and the proxy opens a TCP tunnel to that
// host when, and only when, the host is on the allowlist exactly (src/egress/config.ts). It never speaks plain HTTP for
// a client, never caches, never forwards a request it can read, and never adds or reads a header.
//
// Fail closed, every refusal answered and logged:
// - anything but CONNECT, a head that does not parse or is too large, a head that does not arrive in time;
// - a port other than 443, a host not on the list (no suffix, no wildcard, no address literal);
// - a host whose every address is loopback, private, link-local, shared or otherwise not public (the NetworkPolicy's
//   except list, held here too, so a listed name that resolves inward is not a way in);
// - a host that does not resolve, an upstream that does not connect in time;
// - more open connections than the ceiling.
// One `egress.refused` line a minute per distinct refusal: its closed code and, where the client named one, the host as
// Untrusted (the name is attacker-influenced: it is hashed, never written). A host already on the allowlist that failed
// to resolve or connect is named when it is an AWS service endpoint. Connections that became tunnels are counted by host
// class and outcome, bytes by class and direction (catalogue wardensec.egress.connects and .bytes), and said in one
// `egress.allowed` line a minute at most: the scanner opens up to one tunnel per AWS call, so a line each would grow the
// bill with the estate and push the refusals off the screen. A customer's own host (a webhook) is never written.
//
// Bounded: open connections, head bytes, the wait for a head, the upstream connect, a tunnel's idle time and its whole
// life. It terminates no TLS and injects no key, and it runs no resolver, broker port or metrics listener.

import { lookup as dnsLookup } from "node:dns/promises";
import { BlockList, createConnection, createServer, isIP, type Server, type Socket } from "node:net";
import { type LogId, logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { type Untrusted, untrusted } from "../obs/untrusted.js";
import { EGRESS_UPSTREAM_PORT, type EgressConfig, HOST_CLASS, type HostClass } from "./config.js";
import { EGRESS_REFUSAL_HEADER, EGRESS_REFUSALS, type EgressRefusal } from "./refusals.js";

export {
  EGRESS_REFUSAL_CODES,
  EGRESS_REFUSAL_HEADER,
  EGRESS_REFUSALS,
  type EgressRefusal,
  egressRefusalOf,
} from "./refusals.js";

const REASON: Readonly<Record<number, string>> = {
  400: "Bad Request",
  403: "Forbidden",
  405: "Method Not Allowed",
  408: "Request Timeout",
  502: "Bad Gateway",
  503: "Service Unavailable",
};

export interface EgressLimits {
  /** Open client connections; one more is answered 503 and closed. */
  readonly maxConnections: number;
  /** The request line and headers together. */
  readonly maxHeadBytes: number;
  /** From accept to the end of the head. */
  readonly headTimeoutMs: number;
  /** Resolution and the upstream TCP connect together. */
  readonly connectTimeoutMs: number;
  /** A tunnel with no byte either way for this long is closed. */
  readonly idleTimeoutMs: number;
  /** A tunnel is closed this long after it opened, busy or not. */
  readonly maxTunnelMs: number;
}

export const EGRESS_LIMITS: EgressLimits = Object.freeze({
  maxConnections: 512,
  maxHeadBytes: 8 * 1024,
  headTimeoutMs: 10_000,
  connectTimeoutMs: 10_000,
  idleTimeoutMs: 5 * 60_000,
  maxTunnelMs: 60 * 60_000,
});

export type ConnectOutcome = "ok" | "failed";
export type Direction = "in" | "out";

/** The catalogue entries the counters below feed (src/obs/catalog.ts; the 9465 listener exposes them). */
export const EGRESS_METRICS = Object.freeze({
  connects: "wardensec.egress.connects",
  bytes: "wardensec.egress.bytes",
} as const);

/** Counts since start: connections that reached an allowlisted host by class and outcome, bytes by class and direction. */
export class EgressCounters {
  readonly connects = Object.fromEntries(HOST_CLASS.map((c) => [c, { ok: 0, failed: 0 }])) as Record<
    HostClass,
    Record<ConnectOutcome, number>
  >;
  readonly bytes = Object.fromEntries(HOST_CLASS.map((c) => [c, { in: 0, out: 0 }])) as Record<
    HostClass,
    Record<Direction, number>
  >;
  refused = 0;
}

/**
 * Addresses the proxy never connects to: the egress NetworkPolicy's except list and the other non-public IPv4 blocks,
 * and their IPv6 counterparts. BlockList matches 128-bit addresses regardless of compression or dotted tails.
 * Keep separate lists so denying the IPv4-mapped prefix does not also deny native IPv4.
 */
export function inwardAddresses(): { readonly v4: BlockList; readonly v6: BlockList } {
  const v4 = new BlockList();
  for (const [net, bits] of [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.0.0.0", 24],
    ["192.168.0.0", 16],
    ["198.18.0.0", 15],
    ["224.0.0.0", 3],
  ] as const)
    v4.addSubnet(net, bits, "ipv4");
  const v6 = new BlockList();
  for (const [net, bits] of [
    ["::", 96],
    ["::ffff:0:0", 96],
    ["::ffff:0:0:0", 96],
    ["64:ff9b::", 96],
    ["64:ff9b:1::", 48],
    ["100::", 64],
    ["2001::", 32],
    ["2001:2::", 48],
    ["2001:db8::", 32],
    ["2002::", 16],
    ["fc00::", 7],
    ["fe80::", 10],
    ["fec0::", 10],
    ["ff00::", 8],
  ] as const)
    v6.addSubnet(net, bits, "ipv6");
  return { v4, v6 };
}

const INWARD = inwardAddresses();

export function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return !INWARD.v4.check(ip, "ipv4");
  return family === 6 && !ip.includes("%") && !INWARD.v6.check(ip, "ipv6");
}

export type Resolve = (host: string) => Promise<readonly string[]>;
export type Dial = (ip: string, port: number) => Socket;

const defaultResolve: Resolve = async (host) =>
  (await dnsLookup(host, { all: true, verbatim: true })).map((a) => a.address);
const defaultDial: Dial = (ip, port) => createConnection({ host: ip, port });

const MAX_IPV4_ATTEMPTS = 4;

function upstreamCandidates(addresses: readonly string[], ipv4Failover: boolean): readonly string[] {
  if (!ipv4Failover) {
    const first = addresses.find(isPublicAddress);
    return first === undefined ? [] : [first];
  }
  const candidates = new Set<string>();
  for (const ip of addresses) {
    if (isIP(ip) !== 4 || !isPublicAddress(ip)) continue;
    candidates.add(ip);
    if (candidates.size === MAX_IPV4_ATTEMPTS) break;
  }
  return [...candidates];
}

export interface EgressProxyOptions {
  readonly config: EgressConfig;
  /** ECS only. Recheck approved webhook and Athena destinations outside the pinned routes. */
  readonly webhookAllowed?: (host: string) => Promise<boolean>;
  readonly log: ObsLog;
  readonly limits?: Partial<EgressLimits>;
  readonly resolve?: Resolve;
  readonly dial?: Dial;
  /** The dedicated ECS ALB key tunnel can try multiple public IPv4 answers before opening a tunnel. */
  readonly upstreamPolicy?: "public-ipv4-failover";
  /** The upstream port, 443 unless a test dials a local listener. */
  readonly upstreamPort?: number;
  /** The window refusals and tunnels are counted over before a line says them (60 s). Tests shorten it. */
  readonly refusalWindowMs?: number;
}

export interface EgressProxy {
  readonly server: Server;
  readonly counters: EgressCounters;
  /** Say the refusals counted so far now, as the window's end would. */
  flushRefusals(): void;
  /** Say the tunnels counted so far now, as the window's end would. */
  flushAllowed(): void;
  /** Open client connections now. */
  open(): number;
  /** Stop accepting; after `graceMs`, close every connection still open. */
  close(graceMs: number): Promise<void>;
}

// `CONNECT host:port HTTP/1.x`: an authority of a lower-cased name (or anything else, refused below) and decimal port.
const REQUEST_LINE = /^([A-Z]{1,16}) ([^\s]{1,300}) HTTP\/1\.[01]$/;
const AUTHORITY = /^([A-Za-z0-9.-]{1,253}):([0-9]{1,5})$/;
const HEAD_END = Buffer.from("\r\n\r\n");

/** The most distinct (code, host, client) counts held in one window; the rest are counted into `unlisted`. */
export const REFUSAL_KEYS_MAX = 256;
export const REFUSAL_WINDOW_MS = 60_000;
/** The most distinct hosts counted in one window, and the busiest of them one line names. */
export const ALLOWED_KEYS_MAX = 512;
export const ALLOWED_HOSTS_LISTED = 10;

// An AWS service's own endpoint: `<service>`, `<service>.<region>` or `api.<service>.<region>` under amazonaws.com. Any
// other name there can carry text a customer chose (a bucket, a load balancer, an API id), so the suffix alone is not
// enough.
const AWS_SERVICE_HOST =
  /^(?:[a-z0-9-]{2,40}|(?:api\.)?[a-z0-9-]{2,40}\.[a-z]{2}(?:-[a-z]+)+-[0-9])\.amazonaws\.com(?:\.cn)?$/;

/** An allowlisted host as a log field: an AWS service endpoint by name, any other host as its hash. */
export function allowedHostField(host: string): LogId<"aws_host"> | Untrusted {
  return (AWS_SERVICE_HOST.test(host) ? logId("aws_host", host) : null) ?? untrusted(host);
}

/** The client's address as a plain IPv4 text (an IPv4-mapped IPv6 address unwrapped), or undefined. */
export function clientAddress(raw: string | undefined): string | undefined {
  const v4 = raw?.replace(/^::ffff:/i, "");
  return v4 !== undefined && isIP(v4) === 4 ? v4 : undefined;
}

export function createEgressProxy(o: EgressProxyOptions): EgressProxy {
  const limits: EgressLimits = { ...EGRESS_LIMITS, ...o.limits };
  const resolve = o.resolve ?? defaultResolve;
  const dial = o.dial ?? defaultDial;
  const upstreamPort = o.upstreamPort ?? EGRESS_UPSTREAM_PORT;
  const counters = new EgressCounters();
  const clients = new Set<Socket>();
  const upstreams = new Set<Socket>();
  const allow = o.config.hosts;

  // Refusals are counted per (code, host, client) and said once a window, not once each: "refused <host digest> x N in
  // the last minute from <client>". The host stays a keyed digest; the client is the pod's address as the kernel gave it.
  const refusedNow = new Map<
    string,
    { code: EgressRefusal; host: string | undefined; listed: boolean; client: string | undefined; n: number }
  >();
  let unlisted = 0;
  const windowS = Math.round((o.refusalWindowMs ?? REFUSAL_WINDOW_MS) / 1000);
  const flushRefusals = (): void => {
    for (const r of refusedNow.values()) {
      o.log.warn("egress.refused", {
        code: r.code,
        ...(r.host === undefined ? {} : { host: r.listed ? allowedHostField(r.host) : untrusted(r.host) }),
        client: r.client === undefined ? "none" : logId("ipv4", r.client),
        count: r.n,
        window_s: windowS,
      });
    }
    if (unlisted > 0) o.log.warn("egress.refused", { count: unlisted, window_s: windowS, unlisted: true });
    refusedNow.clear();
    unlisted = 0;
  };

  // Tunnels are counted per host and said once a window in one line, its busiest hosts first.
  const allowedNow = new Map<string, { host: string; cls: HostClass; n: number }>();
  let allowedTotal = 0;
  const flushAllowed = (): void => {
    if (allowedTotal === 0) return;
    const busiest = [...allowedNow.values()].sort((a, b) => b.n - a.n).slice(0, ALLOWED_HOSTS_LISTED);
    o.log.info("egress.allowed", {
      count: allowedTotal,
      window_s: windowS,
      hosts: busiest.map((a) => ({ host: allowedHostField(a.host), class: a.cls, count: a.n })),
      // tunnels to every other host, those past the key cap included
      count_unlisted: allowedTotal - busiest.reduce((sum, a) => sum + a.n, 0),
    });
    allowedNow.clear();
    allowedTotal = 0;
  };
  const flush = (): void => {
    flushAllowed();
    flushRefusals();
  };
  const flushTimer = setInterval(flush, o.refusalWindowMs ?? REFUSAL_WINDOW_MS);
  flushTimer.unref();

  const refuse = (client: Socket, code: EgressRefusal, host?: string | undefined, listed = false): void => {
    counters.refused += 1;
    const from = clientAddress(client.remoteAddress);
    const key = `${code}|${host ?? ""}|${from ?? ""}`;
    const seen = refusedNow.get(key);
    if (seen !== undefined) seen.n += 1;
    else if (refusedNow.size < REFUSAL_KEYS_MAX) refusedNow.set(key, { code, host, listed, client: from, n: 1 });
    else unlisted += 1;
    if (client.destroyed) return;
    const status = EGRESS_REFUSALS[code];
    client.setTimeout(0);
    client.removeAllListeners("data");
    client.end(
      `HTTP/1.1 ${status} ${REASON[status]}\r\n${EGRESS_REFUSAL_HEADER}: ${code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`,
    );
    // A client that never reads the answer is not kept: the socket goes whatever the write did.
    const t = setTimeout(() => client.destroy(), 1000);
    t.unref();
    client.once("close", () => clearTimeout(t));
  };

  const openTunnel = (client: Socket, up: Socket, cls: HostClass, early: Buffer): void => {
    counters.connects[cls].ok += 1;
    upstreams.add(up);
    const close = (): void => {
      up.destroy();
      client.destroy();
    };
    const life = setTimeout(close, limits.maxTunnelMs);
    life.unref();
    up.once("close", () => {
      upstreams.delete(up);
      clearTimeout(life);
      client.destroy();
    });
    client.once("close", () => {
      clearTimeout(life);
      up.destroy();
    });
    client.setTimeout(limits.idleTimeoutMs, close);
    up.setTimeout(limits.idleTimeoutMs, close);
    client.on("data", (b: Buffer) => {
      counters.bytes[cls].out += b.length;
    });
    up.on("data", (b: Buffer) => {
      counters.bytes[cls].in += b.length;
    });
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (early.length > 0) {
      counters.bytes[cls].out += early.length;
      up.write(early);
    }
    client.pipe(up);
    up.pipe(client);
    client.resume();
  };

  const tunnel = async (client: Socket, host: string, cls: HostClass, early: Buffer): Promise<void> => {
    let upstream: Socket | undefined;
    let attemptTimeout: NodeJS.Timeout | undefined;
    let done = false;
    const expiresAt = performance.now() + limits.connectTimeoutMs;
    const settle = (): boolean => {
      if (done) return false;
      done = true;
      clearTimeout(deadline);
      clearTimeout(attemptTimeout);
      client.removeListener("close", onClientGone);
      return true;
    };
    const abandonUpstream = (): void => {
      const abandoned = upstream;
      upstream = undefined;
      abandoned?.destroy();
    };
    const fail = (code: EgressRefusal): void => {
      if (!settle()) return;
      if (code !== "EGRESS_ADDRESS_REFUSED") counters.connects[cls].failed += 1;
      abandonUpstream();
      refuse(client, code, host, true);
    };
    // The client went away before the tunnel opened: nothing to answer, nothing to count.
    const onClientGone = (): void => {
      if (settle()) abandonUpstream();
    };
    const deadline = setTimeout(() => fail("EGRESS_UPSTREAM_FAILED"), limits.connectTimeoutMs);
    deadline.unref();
    client.once("close", onClientGone);

    let addresses: readonly string[];
    try {
      addresses = await resolve(host);
    } catch {
      return fail("EGRESS_RESOLVE_FAILED");
    }
    if (done) return;
    if (addresses.length === 0) return fail("EGRESS_RESOLVE_FAILED");
    const candidates = upstreamCandidates(addresses, o.upstreamPolicy === "public-ipv4-failover");
    if (candidates.length === 0) return fail("EGRESS_ADDRESS_REFUSED");

    const attempt = (index: number): void => {
      if (done) return;
      if (client.destroyed) {
        onClientGone();
        return;
      }
      const ip = candidates[index];
      const remainingMs = expiresAt - performance.now();
      if (ip === undefined || remainingMs <= 0) {
        fail("EGRESS_UPSTREAM_FAILED");
        return;
      }

      let up: Socket;
      try {
        up = dial(ip, upstreamPort);
      } catch {
        attempt(index + 1);
        return;
      }
      upstream = up;
      const retry = (): void => {
        if (done || upstream !== up) return;
        clearTimeout(attemptTimeout);
        abandonUpstream();
        attempt(index + 1);
      };
      up.on("error", () => {
        if (upstream !== up) return;
        if (!done) return retry();
        up.destroy();
        client.destroy();
      });
      up.once("close", retry);
      up.once("connect", () => {
        if (done || upstream !== up) return;
        if (client.destroyed) return onClientGone();
        if (performance.now() >= expiresAt) return fail("EGRESS_UPSTREAM_FAILED");
        settle();
        up.removeListener("close", retry);
        allowedTotal += 1;
        const seen = allowedNow.get(host);
        if (seen !== undefined) seen.n += 1;
        else if (allowedNow.size < ALLOWED_KEYS_MAX) allowedNow.set(host, { host, cls, n: 1 });
        openTunnel(client, up, cls, early);
      });

      // Give each remaining candidate a share of the budget so a stalled dial can't consume it all.
      const remainingCandidates = candidates.length - index;
      if (remainingCandidates > 1) {
        attemptTimeout = setTimeout(retry, remainingMs / remainingCandidates);
        attemptTimeout.unref();
      }
    };
    attempt(0);
  };

  // The head's request line, judged: the host and its class, or the refusal and the host the client named, if any.
  const judge = (
    head: Buffer,
    end: number,
  ): { readonly host: string; readonly cls: HostClass } | { readonly code: EgressRefusal; readonly host?: string } => {
    const text = head.subarray(0, end).toString("latin1");
    const line = REQUEST_LINE.exec(text.split("\r\n", 1)[0] ?? "");
    if (line === null) return { code: "EGRESS_BAD_REQUEST" };
    if (line[1] !== "CONNECT") return { code: "EGRESS_NOT_CONNECT" };
    const target = line[2] as string;
    const authority = AUTHORITY.exec(target);
    if (authority === null) return { code: "EGRESS_BAD_REQUEST", host: target };
    const host = (authority[1] as string).toLowerCase();
    if (authority[2] !== String(EGRESS_UPSTREAM_PORT)) return { code: "EGRESS_PORT_REFUSED", host };
    const cls = allow.get(host);
    return cls === undefined ? { code: "EGRESS_HOST_REFUSED", host } : { host, cls };
  };

  const onConnection = (client: Socket): void => {
    client.on("error", () => client.destroy());
    if (clients.size >= limits.maxConnections) {
      refuse(client, "EGRESS_BUSY");
      return;
    }
    clients.add(client);
    client.once("close", () => clients.delete(client));
    let head: Buffer = Buffer.alloc(0);
    let decided = false;
    // A deadline from accept, not an idle timer: a client trickling a byte at a time must not hold a slot.
    const headDeadline = setTimeout(() => {
      if (!decided) {
        decided = true;
        refuse(client, "EGRESS_HEAD_TIMEOUT");
      }
    }, limits.headTimeoutMs);
    client.once("close", () => clearTimeout(headDeadline));
    const decide = (): void => {
      decided = true;
      clearTimeout(headDeadline);
    };
    const onData = (chunk: Buffer): void => {
      if (decided) return;
      head = head.length === 0 ? chunk : Buffer.concat([head, chunk]);
      const end = head.indexOf(HEAD_END);
      if (end < 0) {
        if (head.length > limits.maxHeadBytes) {
          decide();
          refuse(client, "EGRESS_BAD_REQUEST");
        }
        return;
      }
      decide();
      client.removeListener("data", onData);
      client.pause();
      const verdict =
        end + HEAD_END.length > limits.maxHeadBytes ? { code: "EGRESS_BAD_REQUEST" as const } : judge(head, end);
      const early = Buffer.from(head.subarray(end + HEAD_END.length));
      if (!("code" in verdict)) {
        tunnel(client, verdict.host, verdict.cls, early).catch(() => client.destroy());
      } else if (verdict.code === "EGRESS_HOST_REFUSED" && verdict.host && o.webhookAllowed) {
        const host = verdict.host;
        const timer = setTimeout(() => refuse(client, "EGRESS_HOST_REFUSED", host), limits.headTimeoutMs);
        timer.unref();
        o.webhookAllowed(host)
          .catch(() => false)
          .then((allowed) => {
            clearTimeout(timer);
            if (client.destroyed || client.writableEnded) return;
            if (!allowed) return refuse(client, "EGRESS_HOST_REFUSED", host);
            const cls = /^athena\.[a-z0-9-]+\.amazonaws\.com$/.test(host) ? "regional_api" : "global_api";
            tunnel(client, host, cls, early).catch(() => client.destroy());
          });
      } else refuse(client, verdict.code, verdict.host);
    };
    client.on("data", onData);
  };

  const server = createServer({ allowHalfOpen: false, noDelay: true }, onConnection);
  // The kernel-level ceiling, above the answered one so a refusal can still be written.
  server.maxConnections = limits.maxConnections * 2 + 16;

  return {
    server,
    counters,
    flushRefusals,
    flushAllowed,
    open: () => clients.size,
    close: (graceMs) =>
      new Promise<void>((resolveClose) => {
        clearInterval(flushTimer);
        flush();
        const t = setTimeout(() => {
          for (const s of [...clients, ...upstreams]) s.destroy();
        }, graceMs);
        t.unref();
        server.close(() => {
          clearTimeout(t);
          // Refusals and tunnels counted in the grace window.
          flush();
          resolveClose();
        });
        if (clients.size === 0) clearTimeout(t);
      }),
  };
}
