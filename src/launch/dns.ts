import { randomInt } from "node:crypto";
import { createSocket } from "node:dgram";
import { getServers } from "node:dns";
import { createConnection, isIPv4 } from "node:net";

// A small DNS client over UDP (-3).

export const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, AAAA: 28, CAA: 257 } as const;
export type DnsType = keyof typeof DNS_TYPES;
const TYPE_NAMES = new Map<number, DnsType>(Object.entries(DNS_TYPES).map(([k, v]) => [v, k as DnsType]));

export const RCODE_NAMES = ["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"] as const;
export type DnsRcode = (typeof RCODE_NAMES)[number] | "OTHER" | "TIMEOUT";

export interface DnsRecord {
  name: string;
  type: DnsType | "OTHER";
  ttl: number;
  // A: dotted quad; AAAA: eight hex groups; NS and CNAME: a host name; CAA: `<flags> <tag> "<value>"`; SOA: `<mname>
  // <rname> <serial> <refresh> <retry> <expire> <minimum>`; anything else: hex.
  data: string;
}

export interface DnsMessage {
  id: number;
  qr: boolean;
  aa: boolean;
  tc: boolean;
  rd: boolean;
  ra: boolean;
  rcode: number;
  questions: { name: string; type: number }[];
  answers: DnsRecord[];
  authority: DnsRecord[];
  additional: DnsRecord[];
}

export class DnsFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DnsFormatError";
  }
}

export function normaliseName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

function encodeName(name: string): Buffer {
  const n = normaliseName(name);
  const parts: Buffer[] = [];
  let total = 1;
  if (n !== "") {
    for (const label of n.split(".")) {
      const bytes = Buffer.from(label, "ascii");
      if (bytes.length === 0 || bytes.length > 63) throw new DnsFormatError(`a DNS label must be 1-63 bytes: ${label}`);
      parts.push(Buffer.from([bytes.length]), bytes);
      total += bytes.length + 1;
    }
  }
  if (total > 255) throw new DnsFormatError("a DNS name must be at most 255 bytes");
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
}

function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
}

function encodeData(r: DnsRecord): Buffer {
  switch (r.type) {
    case "A": {
      const octets = r.data.split(".").map(Number);
      if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
        throw new DnsFormatError(`not an IPv4 address: ${r.data}`);
      }
      return Buffer.from(octets);
    }
    case "AAAA": {
      const groups = r.data.split(":");
      if (groups.length !== 8) throw new DnsFormatError(`write AAAA data as eight groups: ${r.data}`);
      return Buffer.concat(groups.map((g) => u16(Number.parseInt(g, 16))));
    }
    case "NS":
    case "CNAME":
      return encodeName(r.data);
    case "SOA": {
      const [mname = "", rname = "", ...nums] = r.data.split(" ");
      return Buffer.concat([encodeName(mname), encodeName(rname), ...nums.slice(0, 5).map((x) => u32(Number(x)))]);
    }
    case "CAA": {
      const m = /^([0-9]{1,3}) ([A-Za-z0-9]{1,15}) "(.*)"$/.exec(r.data);
      if (m === null) throw new DnsFormatError(`write CAA data as <flags> <tag> "<value>": ${r.data}`);
      const tag = Buffer.from(m[2] ?? "", "ascii");
      return Buffer.concat([Buffer.from([Number(m[1]), tag.length]), tag, Buffer.from(m[3] ?? "", "utf8")]);
    }
    default:
      return Buffer.from(r.data, "hex");
  }
}

function encodeRecord(r: DnsRecord): Buffer {
  const data = encodeData(r);
  const type = r.type === "OTHER" ? 0 : DNS_TYPES[r.type];
  return Buffer.concat([encodeName(r.name), u16(type), u16(1), u32(r.ttl), u16(data.length), data]);
}

// Uncompressed: the client's query and the test server's answers.
export function encodeMessage(m: DnsMessage): Buffer {
  const flags =
    (m.qr ? 0x8000 : 0) |
    (m.aa ? 0x0400 : 0) |
    (m.tc ? 0x0200 : 0) |
    (m.rd ? 0x0100 : 0) |
    (m.ra ? 0x0080 : 0) |
    m.rcode;
  return Buffer.concat([
    u16(m.id),
    u16(flags),
    u16(m.questions.length),
    u16(m.answers.length),
    u16(m.authority.length),
    u16(m.additional.length),
    ...m.questions.map((q) => Buffer.concat([encodeName(q.name), u16(q.type), u16(1)])),
    ...m.answers.map(encodeRecord),
    ...m.authority.map(encodeRecord),
    ...m.additional.map(encodeRecord),
  ]);
}

class Reader {
  offset = 0;
  constructor(private readonly buf: Buffer) {}

  need(n: number): void {
    if (this.offset + n > this.buf.length) throw new DnsFormatError("the DNS message is truncated");
  }

  u8(): number {
    this.need(1);
    return this.buf.readUInt8(this.offset++);
  }

  u16(): number {
    this.need(2);
    const v = this.buf.readUInt16BE(this.offset);
    this.offset += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = this.buf.readUInt32BE(this.offset);
    this.offset += 4;
    return v;
  }

  bytes(n: number): Buffer {
    this.need(n);
    const v = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    return v;
  }

  // A name at the current offset, following compression pointers (RFC 1035) at most 64 times.
  name(): string {
    const labels: string[] = [];
    let at = this.offset;
    let jumped = false;
    for (let hops = 0; ; hops++) {
      if (hops > 64 || at >= this.buf.length) throw new DnsFormatError("a DNS name does not end");
      const len = this.buf.readUInt8(at);
      if ((len & 0xc0) === 0xc0) {
        if (at + 1 >= this.buf.length) throw new DnsFormatError("a DNS pointer is truncated");
        const target = ((len & 0x3f) << 8) | this.buf.readUInt8(at + 1);
        if (!jumped) this.offset = at + 2;
        jumped = true;
        at = target;
        continue;
      }
      if (len === 0) {
        if (!jumped) this.offset = at + 1;
        break;
      }
      if (len > 63 || at + 1 + len > this.buf.length) throw new DnsFormatError("a DNS label is malformed");
      labels.push(this.buf.subarray(at + 1, at + 1 + len).toString("latin1"));
      at += 1 + len;
    }
    const name = labels.join(".").toLowerCase();
    if (name.length > 253) throw new DnsFormatError("a DNS name is too long");
    return name;
  }
}

function decodeRecord(r: Reader): DnsRecord {
  const name = r.name();
  const typeCode = r.u16();
  r.u16();
  const ttl = r.u32();
  const length = r.u16();
  const end = r.offset + length;
  r.need(length);
  const type = TYPE_NAMES.get(typeCode) ?? "OTHER";
  let data: string;
  switch (type) {
    case "A":
      data = [...r.bytes(4)].join(".");
      break;
    case "AAAA": {
      const raw = r.bytes(16);
      data = Array.from({ length: 8 }, (_, i) => raw.readUInt16BE(i * 2).toString(16)).join(":");
      break;
    }
    case "NS":
    case "CNAME":
      data = r.name();
      break;
    case "SOA":
      data = [r.name(), r.name(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32()].join(" ");
      break;
    case "CAA": {
      const flags = r.u8();
      const tag = r.bytes(r.u8()).toString("latin1").toLowerCase();
      data = `${flags} ${tag} "${r.bytes(end - r.offset).toString("utf8")}"`;
      break;
    }
    default:
      data = r.bytes(length).toString("hex");
  }
  if (r.offset !== end) throw new DnsFormatError(`a ${type} record's length does not match its data`);
  return { name, type, ttl, data };
}

export function decodeMessage(buf: Buffer): DnsMessage {
  const r = new Reader(buf);
  const id = r.u16();
  const flags = r.u16();
  const counts = [r.u16(), r.u16(), r.u16(), r.u16()] as const;
  if (counts.some((c) => c > 256)) throw new DnsFormatError("a DNS message claims too many records");
  const questions = Array.from({ length: counts[0] }, () => {
    const name = r.name();
    const type = r.u16();
    r.u16();
    return { name, type };
  });
  const records = (n: number) => Array.from({ length: n }, () => decodeRecord(r));
  return {
    id,
    qr: (flags & 0x8000) !== 0,
    aa: (flags & 0x0400) !== 0,
    tc: (flags & 0x0200) !== 0,
    rd: (flags & 0x0100) !== 0,
    ra: (flags & 0x0080) !== 0,
    rcode: flags & 0x000f,
    questions,
    answers: records(counts[1]),
    authority: records(counts[2]),
    additional: records(counts[3]),
  };
}

export interface DnsServer {
  // An IPv4 literal.
  host: string;
  port?: number;
}

export interface DnsAnswer {
  rcode: DnsRcode;
  authoritative: boolean;
  answers: DnsRecord[];
  authority: DnsRecord[];
}

export interface DnsQueryOptions {
  recursive: boolean;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface DnsClient {
  query(name: string, type: DnsType, server: DnsServer, opts: DnsQueryOptions): Promise<DnsAnswer>;
}

export const DNS_TIMEOUT_MS = 2500;
const DNS_ATTEMPTS = 2;
const IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;
const TIMEOUT: DnsAnswer = { rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] };

function queryBytes(id: number, wanted: string, type: DnsType, recursive: boolean): Buffer {
  return encodeMessage({
    id,
    qr: false,
    aa: false,
    tc: false,
    rd: recursive,
    ra: false,
    rcode: 0,
    questions: [{ name: wanted, type: DNS_TYPES[type] }],
    answers: [],
    authority: [],
    additional: [],
  });
}

function matchingAnswer(buf: Buffer, id: number, wanted: string, type: DnsType): DnsAnswer | undefined {
  const message = decodeMessage(buf);
  const question = message.questions[0];
  if (
    !message.qr ||
    message.id !== id ||
    message.questions.length !== 1 ||
    question?.name !== wanted ||
    question.type !== DNS_TYPES[type]
  )
    return undefined;
  if (message.tc) return TIMEOUT;
  return {
    rcode: RCODE_NAMES[message.rcode] ?? "OTHER",
    authoritative: message.aa,
    answers: message.answers,
    authority: message.authority,
  };
}

function once(name: string, type: DnsType, server: DnsServer, opts: DnsQueryOptions): Promise<DnsAnswer> {
  if (opts.signal?.aborted) return Promise.resolve(TIMEOUT);
  return new Promise((resolve) => {
    const socket = createSocket("udp4");
    const id = randomInt(0, 65536);
    const wanted = normaliseName(name);
    let settled = false;
    const finish = (answer: DnsAnswer) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", cancel);
      socket.close();
      resolve(answer);
    };
    const cancel = () => finish(TIMEOUT);
    const timer = setTimeout(cancel, opts.timeoutMs ?? DNS_TIMEOUT_MS);
    opts.signal?.addEventListener("abort", cancel, { once: true });
    socket.on("error", cancel);
    const port = server.port ?? 53;
    socket.on("message", (buf, remote) => {
      if (remote.address !== server.host || remote.port !== port) return;
      try {
        const answer = matchingAnswer(buf, id, wanted, type);
        if (answer !== undefined) finish(answer);
      } catch {
        // Ignore malformed datagrams and keep waiting for the matching response.
      }
    });
    const query = queryBytes(id, wanted, type, opts.recursive);
    socket.send(query, port, server.host, (err) => {
      if (err) finish(TIMEOUT);
    });
  });
}

export function udpDnsClient(): DnsClient {
  return {
    async query(name, type, server, opts) {
      if (!IPV4.test(server.host)) throw new DnsFormatError("a DNS server must be an IPv4 address");
      encodeName(name);
      let answer = TIMEOUT;
      for (let attempt = 0; attempt < DNS_ATTEMPTS && answer.rcode === "TIMEOUT" && !opts.signal?.aborted; attempt++) {
        answer = await once(name, type, server, opts);
      }
      return answer;
    },
  };
}

/** Direct queries to the same endpoint over TCP when a firewall denies UDP or the UDP answer is truncated. */
export function udpThenTcpDnsClient(): DnsClient {
  return {
    async query(name, type, server, opts) {
      if (!IPV4.test(server.host)) throw new DnsFormatError("a DNS server must be an IPv4 address");
      const udp = await once(name, type, server, opts);
      if (udp.rcode !== "TIMEOUT" || opts.signal?.aborted) return udp;
      const id = randomInt(0, 65536);
      const wanted = normaliseName(name);
      const bytes = queryBytes(id, wanted, type, opts.recursive);
      return new Promise((resolve) => {
        const socket = createConnection({ host: server.host, port: server.port ?? 53 });
        const finish = (answer: DnsAnswer) => {
          clearTimeout(timer);
          opts.signal?.removeEventListener("abort", cancel);
          socket.destroy();
          resolve(answer);
        };
        const cancel = () => finish(TIMEOUT);
        const timer = setTimeout(cancel, opts.timeoutMs ?? DNS_TIMEOUT_MS);
        opts.signal?.addEventListener("abort", cancel, { once: true });
        socket.once("error", cancel);
        socket.once("end", cancel);
        socket.once("connect", () => socket.write(Buffer.concat([u16(bytes.length), bytes])));
        let received = Buffer.alloc(0);
        socket.on("data", (chunk: Buffer) => {
          received = Buffer.concat([received, chunk]);
          if (received.length < 2) return;
          const size = received.readUInt16BE();
          if (received.length < size + 2) return;
          try {
            finish(matchingAnswer(received.subarray(2, size + 2), id, wanted, type) ?? TIMEOUT);
          } catch {
            cancel();
          }
        });
      });
    },
  };
}

export const PUBLIC_RESOLVERS: readonly DnsServer[] = [{ host: "1.1.1.1" }, { host: "8.8.8.8" }];

// Where the checks send their questions: the public resolvers, and the port authoritative servers listen on.
export interface DnsEnv {
  client: DnsClient;
  resolvers: readonly DnsServer[];
  authoritativePort?: number;
  timeoutMs?: number;
  via?: "udp" | "https";
}

export class DnsUnreadable extends Error {
  constructor(readonly sentence: string) {
    super(sentence);
    this.name = "DnsUnreadable";
  }
}

export const CONTROL_NAME = "aws.amazon.com";

export async function seesPublicDns(env: DnsEnv): Promise<boolean> {
  try {
    const answers = await askResolvers(env, CONTROL_NAME, "A");
    return answers.some((a) => a.answer.rcode === "NOERROR" && a.answer.answers.some((r) => r.type === "A"));
  } catch {
    return false;
  }
}

export function systemDnsEnv(): DnsEnv {
  const local = getServers()
    .filter(isIPv4)
    .map((host) => ({ host }));
  return {
    client: udpThenTcpDnsClient(),
    resolvers: local.length > 0 ? local : PUBLIC_RESOLVERS,
  };
}

export function publicDnsEnv(): DnsEnv {
  return { client: udpDnsClient(), resolvers: PUBLIC_RESOLVERS };
}

// The values of `type` records owned by `name`, from the answer and the authority section (a referral carries NS there).
export function recordsAt(answer: DnsAnswer, name: string, type: DnsType): string[] {
  const owner = normaliseName(name);
  return [...answer.answers, ...answer.authority]
    .filter((r) => r.type === type && r.name === owner)
    .map((r) => normaliseName(r.data));
}

export interface ServerAnswer {
  server: string;
  answer: DnsAnswer;
  // The address an authoritative question went to; null when the name server had none.
  ip?: string | null;
}

// One recursive question to each public resolver.
export function askResolvers(env: DnsEnv, name: string, type: DnsType): Promise<ServerAnswer[]> {
  return Promise.all(
    env.resolvers.map(async (server) => ({
      server: server.host,
      answer: await env.client.query(name, type, server, { recursive: true, timeoutMs: env.timeoutMs }),
    })),
  );
}

// The IPv4 addresses of a host, from the first resolver that answers.
export async function ipv4Of(env: DnsEnv, host: string): Promise<string[]> {
  for (const server of env.resolvers) {
    const answer = await env.client.query(host, "A", server, { recursive: true, timeoutMs: env.timeoutMs });
    if (answer.rcode === "NOERROR") {
      const ips = answer.answers.filter((r) => r.type === "A").map((r) => r.data);
      if (ips.length > 0) return ips;
    }
  }
  return [];
}

export interface ZoneCut {
  zone: string;
  nameServers: string[];
}

// The closest enclosing zone of `name` that public DNS delegates: the first ancestor, walking up from the parent, with
// NS records of its own. Null when no ancestor below the top-level domain has them or no resolver answers.
export async function parentZone(env: DnsEnv, name: string, includeTopLevel = false): Promise<ZoneCut | null> {
  const labels = normaliseName(name).split(".");
  const last = includeTopLevel ? labels.length : labels.length - 1;
  for (let i = 1; i < last; i++) {
    const ancestor = labels.slice(i).join(".");
    for (const { answer } of await askResolvers(env, ancestor, "NS")) {
      const ns = answer.answers.filter((r) => r.type === "NS" && r.name === ancestor).map((r) => normaliseName(r.data));
      if (answer.rcode === "NOERROR" && ns.length > 0) return { zone: ancestor, nameServers: [...new Set(ns)].sort() };
    }
  }
  return null;
}

// One non-recursive question to each of a zone's authoritative servers, by host name.
export function askAuthoritative(
  env: DnsEnv,
  nameServers: readonly string[],
  name: string,
  type: DnsType,
): Promise<ServerAnswer[]> {
  if (env.via === "https") return askResolvers(env, name, type);
  return Promise.all(
    nameServers.map(async (ns) => {
      const [ip] = await ipv4Of(env, ns);
      if (ip === undefined) return { server: ns, ip: null, answer: TIMEOUT };
      const answer = await env.client.query(
        name,
        type,
        { host: ip, port: env.authoritativePort },
        { recursive: false, timeoutMs: env.timeoutMs },
      );
      return { server: ns, ip, answer };
    }),
  );
}
