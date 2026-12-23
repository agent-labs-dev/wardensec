import { describe, expect, it, vi } from "vitest";
import { rr } from "../launch/__fixtures__/dns-server.js";
import type { DnsAnswer, DnsClient } from "../launch/dns.js";
import { checkDelegation, EDGE_READ_TIMEOUT_MS, readDelegation } from "./delegation.js";

const ZONE = "wardensec.team.example.com";
const PARENT = "example.com";
const PARENT_NS = ["ns1.example.com", "ns2.example.com"];
const CHILD_NS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.com"];
const PARENT_IPS = ["8.8.4.1", "8.8.4.2"] as const;
const referral: DnsAnswer = {
  rcode: "NOERROR",
  authoritative: false,
  answers: [],
  authority: CHILD_NS.map((ns) => rr(ZONE, "NS", ns)),
};
const noDelegation: DnsAnswer = {
  rcode: "NOERROR",
  authoritative: true,
  answers: [],
  authority: [rr(PARENT, "SOA", "ns1.example.com hostmaster.example.com 1 7200 900 1209600 300")],
};
const signal = new AbortController().signal;

function dnsWith(answer: DnsAnswer) {
  return {
    resolveNs: vi.fn((name: string, _signal: AbortSignal) =>
      name === `${PARENT}.`
        ? Promise.resolve(PARENT_NS)
        : Promise.reject(Object.assign(new Error("dns"), { code: "ENOTFOUND" })),
    ),
    resolve4: vi.fn(
      (name: string): Promise<string[]> =>
        Promise.resolve([name === "ns1.example.com." ? PARENT_IPS[0] : PARENT_IPS[1]]),
    ),
    query: vi.fn<DnsClient["query"]>().mockResolvedValue(answer),
  };
}

describe("the delegation check", () => {
  it("reads the referral directly from the enclosing zone even when the resolver would report NXDOMAIN for the child", async () => {
    const dns = dnsWith(referral);
    expect(await readDelegation(dns, ZONE, signal)).toEqual({ status: "answered", servers: CHILD_NS });
    expect(dns.resolveNs.mock.calls).toEqual([
      ["team.example.com.", signal],
      ["example.com.", signal],
    ]);
    for (const host of PARENT_IPS) {
      expect(dns.query).toHaveBeenCalledWith(ZONE, "NS", { host }, { recursive: false, signal });
    }
  });

  it("distinguishes an undelegated name served by its parent from an authoritative NXDOMAIN", async () => {
    expect(await readDelegation(dnsWith(noDelegation), ZONE, signal)).toEqual({
      status: "nodata",
      served_by: PARENT_NS,
    });
    expect(await readDelegation(dnsWith({ ...noDelegation, rcode: "NXDOMAIN" }), ZONE, signal)).toEqual({
      status: "nxdomain",
    });
  });

  it.each(["TIMEOUT", "REFUSED", "NXDOMAIN"] as const)(
    "%s without proof from the parent leaves the check unobserved",
    async (rcode) => {
      const dns = dnsWith({ rcode, authoritative: false, answers: [], authority: [] });
      expect(await readDelegation(dns, ZONE, signal)).toEqual({ status: "unresolved" });
    },
  );

  it("does not mistake a child's authoritative apex answer for a parent-side referral", async () => {
    const dns = dnsWith({ ...referral, authoritative: true, answers: referral.authority, authority: [] });
    expect(await readDelegation(dns, ZONE, signal)).toEqual({ status: "unresolved" });
  });

  it("leaves a disagreement between the parent's servers unobserved", async () => {
    const dns = dnsWith(referral);
    dns.query.mockResolvedValueOnce(noDelegation);
    expect(await readDelegation(dns, ZONE, signal)).toEqual({ status: "unresolved" });
  });

  it("does not send packets to private or link-local addresses, or start after cancellation", async () => {
    const dns = dnsWith(referral);
    dns.resolve4.mockResolvedValue(["10.0.0.1", "169.254.169.254"]);
    expect(await readDelegation(dns, ZONE, signal)).toEqual({ status: "unresolved" });
    expect(dns.query).not.toHaveBeenCalled();
    dns.resolveNs.mockClear();
    expect(await readDelegation(dns, ZONE, AbortSignal.abort())).toEqual({ status: "unresolved" });
    expect(dns.resolveNs).not.toHaveBeenCalled();
  });
});

describe("the recursive fallback", () => {
  it("accepts an exact recursive match after an unread parent", async () => {
    const dns = dnsWith({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] });
    dns.resolveNs.mockResolvedValueOnce(PARENT_NS).mockResolvedValueOnce(CHILD_NS);
    expect(await checkDelegation(dns, ZONE, CHILD_NS, signal)).toEqual({ status: "recursive_match" });
    expect(dns.resolveNs).toHaveBeenLastCalledWith(`${ZONE}.`, expect.any(AbortSignal));
  });

  it("returns a differing recursive set for the drift verdict", async () => {
    const dns = dnsWith({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] });
    dns.resolveNs.mockResolvedValueOnce(PARENT_NS).mockResolvedValueOnce(CHILD_NS);
    expect(await checkDelegation(dns, ZONE, PARENT_NS, signal)).toEqual({ status: "answered", servers: CHILD_NS });
  });

  it.each([true, false])("walks up from NODATA and compares the serving parent set (match: %s)", async (matches) => {
    const dns = dnsWith({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] });
    dns.resolveNs.mockImplementation((name) => {
      if (name === `${PARENT}.`) return Promise.resolve(PARENT_NS);
      return Promise.reject(Object.assign(new Error("dns"), { code: "ENODATA" }));
    });
    expect(await checkDelegation(dns, ZONE, matches ? PARENT_NS : CHILD_NS, signal)).toEqual(
      matches ? { status: "recursive_match" } : { status: "answered", servers: PARENT_NS },
    );
    expect(dns.resolveNs.mock.calls.slice(-3).map(([name]) => name)).toEqual([
      `${ZONE}.`,
      "team.example.com.",
      `${PARENT}.`,
    ]);
  });

  it.each(["ENOTFOUND", "ESERVFAIL", "ETIMEOUT"])("leaves %s unobserved", async (code) => {
    const dns = dnsWith({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] });
    dns.resolveNs.mockResolvedValueOnce(PARENT_NS).mockRejectedValueOnce(Object.assign(new Error("dns"), { code }));
    expect(await checkDelegation(dns, ZONE, CHILD_NS, signal)).toEqual({ status: "unresolved" });
  });

  it("keeps the direct referral when it differs from the configured servers", async () => {
    const dns = dnsWith(referral);
    expect(await checkDelegation(dns, ZONE, PARENT_NS, signal)).toEqual({ status: "answered", servers: CHILD_NS });
    expect(dns.resolveNs).not.toHaveBeenCalledWith(`${ZONE}.`, expect.any(AbortSignal));
  });

  it("shares the three-second deadline between the two reads", async () => {
    const dns = dnsWith(referral);
    const pending = (s: AbortSignal) =>
      new Promise<never>((_, reject) => {
        s.addEventListener("abort", () => reject(s.reason), { once: true });
      });
    dns.resolveNs.mockResolvedValueOnce(PARENT_NS).mockImplementationOnce((_name, s) => pending(s));
    dns.query.mockImplementation((_name, _type, _server, opts) => pending(opts.signal ?? signal));
    const start = performance.now();
    expect(await checkDelegation(dns, ZONE, CHILD_NS, signal)).toEqual({ status: "unresolved" });
    expect(dns.resolveNs).toHaveBeenLastCalledWith(`${ZONE}.`, expect.any(AbortSignal));
    expect(performance.now() - start).toBeLessThan(EDGE_READ_TIMEOUT_MS + 500);
  });
});
