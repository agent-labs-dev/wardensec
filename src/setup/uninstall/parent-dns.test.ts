import { expect, it } from "vitest";
import { retainedOps } from "../../install/retained.js";
import type { DnsAnswer, DnsEnv, DnsRcode, DnsRecord } from "../../launch/dns.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { dnsChangeJournal } from "../dns-change-journal.js";
import { batchRecorder } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";
import { delegationRecords, delegationWithdrawn } from "./parent-dns.js";

const zone = "console.example.test";
const parent = "example.test";
const names = ["ns-1.dns.test", "ns-2.dns.test", "ns-3.dns.test", "ns-4.dns.test"];
const ns = (name: string, server: string): DnsRecord => ({ name, type: "NS", ttl: 300, data: server });
const soa: DnsRecord = { name: parent, type: "SOA", ttl: 60, data: "ns-1.dns.test hostmaster.dns.test 1 60 60 60 60" };
const answer = (
  rcode: DnsRcode,
  answers: DnsRecord[] = [],
  authority: DnsRecord[] = [],
  authoritative = false,
): DnsAnswer => ({ rcode, authoritative, answers, authority });

function env(parentResult: DnsAnswer, cachedResult = answer("NXDOMAIN", [], [soa])): DnsEnv {
  return {
    resolvers: [{ host: "192.0.2.1" }, { host: "192.0.2.2" }],
    client: {
      query(name, type, server, opts) {
        if (name === parent && type === "NS")
          return Promise.resolve(
            answer(
              "NOERROR",
              names.map((server) => ns(parent, server)),
            ),
          );
        if (names.includes(name) && type === "A")
          return Promise.resolve(
            answer("NOERROR", [{ name, type, ttl: 300, data: `192.0.2.${names.indexOf(name) + 10}` }]),
          );
        if (name === zone && type === "NS") {
          if (opts.recursive) return Promise.resolve(cachedResult);
          if (server.host === "192.0.2.13") return Promise.resolve(parentResult);
          return Promise.resolve(answer("NOERROR", [], [soa], true));
        }
        throw new Error(`unplanned DNS query for ${name}`);
      },
    },
  };
}

it("trusts direct parent withdrawal when the public recursive query is refused", async () => {
  const referral = answer(
    "NOERROR",
    [],
    names.map((name) => ns(zone, name)),
  );
  await expect(delegationWithdrawn(zone, env(referral))).resolves.toEqual({ state: "still_delegated", ttl: 300 });
  await expect(delegationWithdrawn(zone, env(answer("NXDOMAIN", [], [soa], true), answer("REFUSED")))).resolves.toEqual(
    { state: "withdrawn" },
  );
  expect(delegationRecords(zone, names)).toBe(names.map((name) => `${zone}. NS ${name}.`).join(", "));
});

it("requires a negative answer from the authority for the enclosing zone", async () => {
  await expect(delegationWithdrawn(zone, env(answer("NXDOMAIN", [], [soa], true)))).resolves.toEqual({
    state: "withdrawn",
  });
  await expect(delegationWithdrawn(zone, env(answer("TIMEOUT")))).resolves.toEqual({ state: "unread_dns" });
  await expect(delegationWithdrawn(zone, env(answer("NXDOMAIN", [], [{ ...soa, name: zone }], true)))).resolves.toEqual(
    {
      state: "unread_dns",
    },
  );
  await expect(delegationWithdrawn(zone, env(answer("NXDOMAIN", [], [soa])))).resolves.toEqual({ state: "unread_dns" });
});

it.each([
  { observedTtl: null, apexTtl: 60, redelegates: true, lifetime: 300 },
  { observedTtl: 600, apexTtl: 60, redelegates: true, lifetime: 600 },
  { observedTtl: 300, apexTtl: 600, redelegates: false, lifetime: 600 },
])(
  "waits in-run for the largest TTL and restarts after redelegation (%j)",
  async ({ observedTtl, apexTtl, redelegates, lifetime }) => {
    const install = "q2r3s4t5";
    const zoneId = "ZTEST";
    const dir = makeTempDir("delegation");
    const journal = batchRecorder(nodeNamesIo(), dir);
    const dnsChanges = dnsChangeJournal(dir);
    if (observedTtl !== null)
      dnsChanges.recordCut({
        v: 1,
        domain: zone,
        classification: "elsewhere",
        cutZone: parent,
        delegationState: "outside-account",
        parentZoneId: null,
        parentZoneName: null,
        zoneId: null,
        zoneName: null,
        nameServers: [],
        observedTtl,
      });
    const start = Date.parse("2026-11-01T00:00:00Z");
    let now = start;
    const sends: number[] = [];
    const withdrawn = answer("NXDOMAIN", [], [soa], true);
    const delegated = answer(
      "NOERROR",
      [],
      names.map((name) => ns(zone, name)),
    );
    const records = [
      { Name: zone, Type: "SOA", TTL: 60, ResourceRecords: [{ Value: soa.data }] },
      { Name: zone, Type: "NS", TTL: apexTtl, ResourceRecords: names.map((Value) => ({ Value })) },
    ];
    const ops = retainedOps({
      account: "111111111111",
      region: "us-east-1",
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
      recordBatch: journal,
      dnsChanges,
      readDelegation: (name, cut) => {
        const answerAtParent = redelegates && (now === start || now === start + 120_000) ? delegated : withdrawn;
        return delegationWithdrawn(name, env(answerAtParent, answer("REFUSED")), cut);
      },
      signed: () => Promise.reject(new Error("unexpected signed client")),
      admin: {
        call(_service, action, input, output) {
          if (action === "ListTagsForResource")
            return Promise.resolve(
              output.parse({
                ResourceTagSet: { ResourceId: zoneId, Tags: [{ Key: "wardensec:install", Value: install }] },
              }),
            );
          if (action === "ListResourceRecordSets")
            return Promise.resolve(output.parse({ IsTruncated: false, ResourceRecordSets: records }));
          if (action === "DeleteHostedZone") {
            expect(input.Id).toBe(zoneId);
            sends.push(now);
            return Promise.resolve(output.parse({}));
          }
          return Promise.reject(new Error(`unexpected call ${action}`));
        },
      },
    });
    expect(await ops.removeRetained("AWS::Route53::HostedZone", zoneId, "us-east-1", install)).toBe("removed");
    const at = start + (redelegates ? 150_000 : 0);
    expect(sends).toEqual([at + lifetime * 1000]);
    expect(journal.delegationWithdrawnAt?.(install, zoneId)).toEqual({ at, ttl: lifetime });
  },
);
