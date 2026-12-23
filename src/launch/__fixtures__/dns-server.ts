import { createSocket } from "node:dgram";
import { DNS_TYPES, type DnsRecord, type DnsType, decodeMessage, encodeMessage, normaliseName } from "../dns.js";

// A fake DNS server on 127.0.0.1 for the launch tests: it plays the public resolvers and every authoritative server at
// once. Answers come from a table keyed "<name> <TYPE>" or from a function; anything unknown is NXDOMAIN. A referral is
// an answer with NS records in `authority` and `aa` false.

export interface FakeAnswer {
  rcode?: "NOERROR" | "SERVFAIL" | "NXDOMAIN" | "REFUSED";
  aa?: boolean;
  answers?: DnsRecord[];
  authority?: DnsRecord[];
  // Never answer: the client times out.
  drop?: boolean;
}

export interface FakeQuestion {
  name: string;
  type: DnsType | "OTHER";
  recursive: boolean;
}

export type FakeTable = Record<string, FakeAnswer>;

export interface FakeDnsServer {
  port: number;
  questions: FakeQuestion[];
  set(key: string, answer: FakeAnswer): void;
  close(): Promise<void>;
}

const RCODES = { NOERROR: 0, SERVFAIL: 2, NXDOMAIN: 3, REFUSED: 5 } as const;
const TYPES = new Map<number, DnsType>(Object.entries(DNS_TYPES).map(([k, v]) => [v, k as DnsType]));

export function rr(name: string, type: DnsType, data: string, ttl = 300): DnsRecord {
  return { name: normaliseName(name), type, ttl, data };
}

export function startFakeDns(
  table: FakeTable = {},
  resolve?: (q: FakeQuestion) => FakeAnswer | undefined,
): Promise<FakeDnsServer> {
  const entries = new Map(Object.entries(table));
  const questions: FakeQuestion[] = [];
  const socket = createSocket("udp4");
  socket.on("message", (buf, remote) => {
    let query: ReturnType<typeof decodeMessage>;
    try {
      query = decodeMessage(buf);
    } catch {
      return;
    }
    const q = query.questions[0];
    if (q === undefined) return;
    const question: FakeQuestion = { name: q.name, type: TYPES.get(q.type) ?? "OTHER", recursive: query.rd };
    questions.push(question);
    const found = resolve?.(question) ?? entries.get(`${question.name} ${question.type}`) ?? { rcode: "NXDOMAIN" };
    if (found.drop === true) return;
    const reply = encodeMessage({
      id: query.id,
      qr: true,
      aa: found.aa ?? true,
      tc: false,
      rd: query.rd,
      ra: true,
      rcode: RCODES[found.rcode ?? "NOERROR"],
      questions: [q],
      answers: found.answers ?? [],
      authority: found.authority ?? [],
      additional: [],
    });
    socket.send(reply, remote.port, remote.address);
  });
  return new Promise((resolveStart) => {
    socket.bind(0, "127.0.0.1", () => {
      resolveStart({
        port: socket.address().port,
        questions,
        set: (key, answer) => entries.set(key, answer),
        close: () => new Promise((done) => socket.close(() => done())),
      });
    });
  });
}

// Answers recursive questions (the public resolvers) and non-recursive ones (authoritative servers) from separate
// tables; a name without an entry is NXDOMAIN.
export function splitWorld(recursive: FakeTable, authoritative: FakeTable): (q: FakeQuestion) => FakeAnswer {
  return (q) => (q.recursive ? recursive : authoritative)[`${q.name} ${q.type}`] ?? { rcode: "NXDOMAIN" };
}
