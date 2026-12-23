import { afterEach, describe, expect, it } from "vitest";
import { type FakeDnsServer, rr, startFakeDns } from "./__fixtures__/dns-server.js";
import {
  askAuthoritative,
  askResolvers,
  type DnsEnv,
  DnsFormatError,
  type DnsMessage,
  decodeMessage,
  encodeMessage,
  ipv4Of,
  parentZone,
  recordsAt,
  udpDnsClient,
} from "./dns.js";

const servers: FakeDnsServer[] = [];

async function server(...args: Parameters<typeof startFakeDns>): Promise<FakeDnsServer> {
  const s = await startFakeDns(...args);
  servers.push(s);
  return s;
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

function env(s: FakeDnsServer): DnsEnv {
  return {
    client: udpDnsClient(),
    resolvers: [{ host: "127.0.0.1", port: s.port }],
    authoritativePort: s.port,
    timeoutMs: 500,
  };
}

describe("DNS messages", () => {
  it("round-trips every record type the checks read", () => {
    const message: DnsMessage = {
      id: 4242,
      qr: true,
      aa: false,
      tc: false,
      rd: false,
      ra: false,
      rcode: 0,
      questions: [{ name: "wardensec.example.com", type: 2 }],
      answers: [
        rr("wardensec.example.com", "A", "192.0.2.10"),
        rr("wardensec.example.com", "AAAA", "2001:db8:0:0:0:0:0:1"),
        rr("example.com", "CAA", '0 issue "amazon.com; account=1"'),
        rr("example.com", "SOA", "ns1.example.com hostmaster.example.com 1 7200 900 1209600 300"),
      ],
      authority: [rr("wardensec.example.com", "NS", "ns-1.awsdns-01.org")],
      additional: [],
    };
    expect(decodeMessage(encodeMessage(message))).toEqual(message);
  });

  it("follows compression pointers and refuses a pointer loop", () => {
    const header = Buffer.from([0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
    const question = Buffer.from([7, ...Buffer.from("example"), 3, ...Buffer.from("com"), 0, 0, 2, 0, 1]);
    const answer = Buffer.from([0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 60, 0, 5, 2, ...Buffer.from("ns"), 0xc0, 12]);
    const decoded = decodeMessage(Buffer.concat([header, question, answer]));
    expect(decoded.aa).toBe(true);
    expect(decoded.answers).toEqual([{ name: "example.com", type: "NS", ttl: 60, data: "ns.example.com" }]);

    const loop = Buffer.concat([
      Buffer.from([0, 1, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
      Buffer.from([0xc0, 12, 0, 2, 0, 1]),
    ]);
    expect(() => decodeMessage(loop)).toThrow(DnsFormatError);
    expect(() => decodeMessage(Buffer.from([0, 1]))).toThrow(/truncated/);
  });
});

describe("udpDnsClient", () => {
  it("asks without recursion and reads a referral's NS from the authority section", async () => {
    const s = await server({
      "wardensec.example.com NS": {
        aa: false,
        authority: [
          rr("wardensec.example.com", "NS", "NS-1.awsdns-01.org."),
          rr("wardensec.example.com", "NS", "ns-2.awsdns-02.co.uk"),
        ],
      },
    });
    const answer = await udpDnsClient().query(
      "wardensec.example.com.",
      "NS",
      { host: "127.0.0.1", port: s.port },
      { recursive: false },
    );
    expect(answer).toMatchObject({ rcode: "NOERROR", authoritative: false, answers: [] });
    expect(recordsAt(answer, "wardensec.example.com", "NS")).toEqual(["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk"]);
    expect(s.questions).toEqual([{ name: "wardensec.example.com", type: "NS", recursive: false }]);
  });

  it("cancels an authoritative request without waiting or retrying", async () => {
    const s = await server({ "wardensec.example.com NS": { drop: true } });
    const controller = new AbortController();
    const answer = udpDnsClient().query(
      "wardensec.example.com",
      "NS",
      { host: "127.0.0.1", port: s.port },
      { recursive: false, timeoutMs: 30_000, signal: controller.signal },
    );
    controller.abort();
    expect((await answer).rcode).toBe("TIMEOUT");
  });

  it("reports NXDOMAIN, and a server that never answers as a timeout", async () => {
    const s = await server({ "gone.example.com A": { drop: true } });
    const client = udpDnsClient();
    const target = { host: "127.0.0.1", port: s.port };
    expect((await client.query("nope.example.com", "A", target, { recursive: true, timeoutMs: 300 })).rcode).toBe(
      "NXDOMAIN",
    );
    expect((await client.query("gone.example.com", "A", target, { recursive: true, timeoutMs: 100 })).rcode).toBe(
      "TIMEOUT",
    );
    await expect(client.query("x.example.com", "A", { host: "resolver.example" }, { recursive: true })).rejects.toThrow(
      /IPv4/,
    );
  });
});

describe("zone walking", () => {
  it("finds the enclosing zone through the resolvers and asks its servers by host name", async () => {
    const s = await server({}, (q) => {
      if (q.recursive && q.name === "example.com" && q.type === "NS") {
        return { answers: [rr("example.com", "NS", "ns1.dns.test"), rr("example.com", "NS", "ns2.dns.test")] };
      }
      if (q.recursive && q.name.endsWith(".dns.test") && q.type === "A") {
        return { answers: [rr(q.name, "A", "127.0.0.1")] };
      }
      if (!q.recursive && q.name === "wardensec.example.com" && q.type === "NS") {
        return { aa: false, authority: [rr("wardensec.example.com", "NS", "ns-1.awsdns-01.org")] };
      }
      return undefined;
    });
    const e = env(s);
    expect(await parentZone(e, "console.wardensec.example.com")).toEqual({
      zone: "example.com",
      nameServers: ["ns1.dns.test", "ns2.dns.test"],
    });
    expect(await ipv4Of(e, "ns1.dns.test")).toEqual(["127.0.0.1"]);
    const answers = await askAuthoritative(e, ["ns1.dns.test", "ns2.dns.test"], "wardensec.example.com", "NS");
    expect(answers.map((a) => [a.server, recordsAt(a.answer, "wardensec.example.com", "NS")])).toEqual([
      ["ns1.dns.test", ["ns-1.awsdns-01.org"]],
      ["ns2.dns.test", ["ns-1.awsdns-01.org"]],
    ]);
    expect((await askResolvers(e, "example.com", "NS"))[0]?.server).toBe("127.0.0.1");
    expect(await parentZone(e, "unknown.test")).toBeNull();
  });
});
