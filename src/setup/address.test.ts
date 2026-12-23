import { afterEach, describe, expect, it } from "vitest";
import type { ReadOnlyAws } from "../install/checks/types.js";
import {
  ACCOUNT,
  DELEGATION,
  dnsEnvFor,
  estateAws,
  PARENT_ZONE_ID,
  PRODUCT_ZONE,
  PRODUCT_ZONE_ID,
  parentWorld,
  REGION,
  VPC,
} from "../launch/__fixtures__/aws.js";
import { type FakeDnsServer, type FakeTable, rr, splitWorld, startFakeDns } from "../launch/__fixtures__/dns-server.js";
import { DNS_TYPES, type DnsType, decodeMessage, encodeMessage } from "../launch/dns.js";
import { addressReader } from "./address.js";
import { Answers } from "./answers.js";
import { type DohPost, httpsDnsEnv } from "./doh.js";
import { resolveSources } from "./resolve.js";
import type { ParameterSource } from "./sources.js";

// The reads A08 and A09 make from the operator's machine, through the real DNS client against a local server that
// plays a network answering NXDOMAIN for every name, or answering nothing.

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function deadNetwork(mode: "nxdomain" | "silent") {
  const server = await startFakeDns({}, mode === "silent" ? () => ({ drop: true }) : undefined);
  servers.push(server);
  return dnsEnvFor(server);
}

const PARENT = { Id: `/hostedzone/${PARENT_ZONE_ID}`, Name: "example.com.", nameServers: DELEGATION };

function answers(whereDnsLives: "route53-here" | "elsewhere") {
  return Answers.parse({
    v: 1,
    region: REGION,
    zone: "wardensec.example.com",
    cluster: "example-cluster",
    whereDnsLives,
    alertEmail: "you@example.com",
    releaseBucket: "wardensec-releases-123456789012",
    release: "v0.4.1",
    repositoryUrl: "https://github.com/example/warden",
    firstOperatorEmail: "you@example.com",
    trailLogGroupName: "/aws/cloudtrail/org",
    wardensecSourceAddressPrefix: "10.42.7.",
    stateRetentionDays: "30",
    watchScope: "this-account",
    consoleProvider: "alb-cognito",
    nodeGroupName: "wardensec",
  });
}

const noStacks = {
  call: () => Promise.reject(new Error("no stack is read for A08")),
} as unknown as ReadOnlyAws;

// A DoH resolver answering from a table keyed "<name> <TYPE>", NXDOMAIN otherwise.
function dohPost(table: FakeTable): DohPost {
  const names = new Map<number, DnsType>(Object.entries(DNS_TYPES).map(([k, v]) => [v, k as DnsType]));
  return (_url, body) => {
    const q = decodeMessage(Buffer.from(body));
    const asked = q.questions[0];
    const found = asked === undefined ? undefined : table[`${asked.name} ${names.get(asked.type)}`];
    const reply = encodeMessage({
      ...q,
      qr: true,
      ra: true,
      rcode: found === undefined ? 3 : 0,
      answers: found?.answers ?? [],
      authority: [],
    });
    return Promise.resolve({ status: 200, headers: {}, body: reply });
  };
}

describe("A08 and A09 on a machine that cannot read public DNS", () => {
  for (const mode of ["nxdomain", "silent"] as const) {
    it(`reads the network and ExistingZoneId from Route 53, and says public DNS was not checked (${mode})`, async () => {
      const aws = estateAws({ zones: [PARENT] });
      const address = addressReader({ aws: aws.aws, region: REGION, account: ACCOUNT, dns: await deadNetwork(mode) });
      const wanted = new Set<ParameterSource>(["addressExistingZoneId", "addressVpcId"]);
      const r = await resolveSources(
        {
          aws: noStacks,
          answers: answers("route53-here"),
          account: ACCOUNT,
          region: REGION,
          partition: "aws",
          address,
        },
        wanted,
      );
      expect(r.values.get("addressVpcId")).toBe(VPC);
      expect(r.values.get("addressExistingZoneId")).toBe(PARENT_ZONE_ID);
      expect(r.unread).toEqual([]);
      const how = r.provenance.get("addressExistingZoneId");
      expect(how).toContain(`Route 53 zone example.com (${PARENT_ZONE_ID})`);
      expect(how).toContain("this machine cannot read public DNS");
      expect(how).toContain("A09");
    });
  }

  it("leaves A09 unread, not refused, and names the values to type", async () => {
    const aws = estateAws({ zones: [PRODUCT_ZONE] });
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
    });
    const read = await address.delegation({
      zone: "wardensec.example.com",
      whereDnsLives: "elsewhere",
      zoneId: PRODUCT_ZONE_ID,
    });
    expect(read.ok).toBe(false);
    if (read.ok) return;
    expect(read.refused).toBe(false);
    expect(read.why).toContain(
      `--parameter ZoneId=${PRODUCT_ZONE_ID} --parameter ZoneNameServers=${DELEGATION.join(",")}`,
    );
  });

  it("still refuses what Route 53 alone answers: no zone here holds the name", async () => {
    const aws = estateAws({ zones: [] });
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
    });
    const read = await address.facts({ zone: "wardensec.example.com", whereDnsLives: "route53-here", cluster: "c" });
    expect(read).toEqual({
      ok: false,
      why: "No Route 53 zone in this account holds wardensec.example.com. Choose 'Another provider'.",
      refused: true,
    });
  });
});

describe("A08 and A09 over DNS over HTTPS when UDP is answered falsely", () => {
  const world: FakeTable = {
    "aws.amazon.com A": { answers: [rr("aws.amazon.com", "A", "192.0.2.1")] },
    "example.com NS": { answers: DELEGATION.map((ns) => rr("example.com", "NS", ns)) },
    "wardensec.example.com NS": { answers: DELEGATION.map((ns) => rr("wardensec.example.com", "NS", ns)) },
  };

  it("finds the zone Route 53 serves and checks the delegation through the resolvers", async () => {
    const aws = estateAws({ zones: [PARENT] });
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
      https: httpsDnsEnv(dohPost(world)),
    });
    const facts = await address.facts({
      zone: "wardensec.example.com",
      whereDnsLives: "route53-here",
      cluster: "example-cluster",
    });
    expect(facts.ok && facts.value.ExistingZoneId).toBe(PARENT_ZONE_ID);
    expect(facts.ok && facts.value.dnsUnread).toBeNull();
    const delegation = await address.delegation({
      zone: "wardensec.example.com",
      whereDnsLives: "route53-here",
      zoneId: PARENT_ZONE_ID,
    });
    expect(delegation).toEqual({ ok: true, value: { nameServers: DELEGATION } });
  });

  it("gives the DNS fix without asking for a second setup during polling", async () => {
    const aws = estateAws({ zones: [PRODUCT_ZONE] });
    aws.set("route53:ListResourceRecordSets", () => ({
      ResourceRecordSets: [{ Name: PRODUCT_ZONE.Name, Type: "NS", TTL: 300 }],
      IsTruncated: false,
    }));
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
      https: httpsDnsEnv(
        dohPost({
          ...world,
          "wardensec.example.com NS": {
            answers: DELEGATION.slice(0, 1).map((ns) => rr("wardensec.example.com", "NS", ns)),
          },
        }),
      ),
    });
    const query = { zone: "wardensec.example.com", whereDnsLives: "elsewhere", zoneId: PRODUCT_ZONE_ID } as const;
    const active = await address.delegation({ ...query, polling: true });
    expect(active).toMatchObject({ ok: false, why: expect.stringContaining("Add the missing ones") });
    expect(active.ok ? "" : active.why).not.toContain("run warden setup again");
    const check = await address.delegation(query);
    expect(check).toMatchObject({ ok: false, why: expect.stringContaining("run warden setup again") });
  });

  it("blocks A09 until the delegated zone has a short apex NS TTL", async () => {
    const aws = estateAws({ zones: [PRODUCT_ZONE] });
    let ttl = 172800;
    aws.set("route53:ListResourceRecordSets", () => ({
      ResourceRecordSets: [{ Name: PRODUCT_ZONE.Name, Type: "NS", TTL: ttl }],
      IsTruncated: false,
    }));
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
      https: httpsDnsEnv(dohPost(world)),
    });
    const q = { zone: "wardensec.example.com", whereDnsLives: "elsewhere", zoneId: PRODUCT_ZONE_ID } as const;
    const blocked = await address.delegation(q);
    expect(blocked).toEqual({
      ok: false,
      refused: true,
      why: `Route 53 zone ${PRODUCT_ZONE_ID} has an apex NS TTL of 172800 seconds for wardensec.example.com. Lower the zone's apex NS TTL in Route 53 to 300 seconds or less, then run warden setup again.`,
    });
    const polling = await address.delegation({ ...q, polling: true });
    expect(polling).toEqual({
      ok: false,
      refused: true,
      why: `Route 53 zone ${PRODUCT_ZONE_ID} has an apex NS TTL of 172800 seconds for wardensec.example.com. Lower the zone's apex NS TTL in Route 53 to 300 seconds or less.`,
    });
    ttl = 300;
    expect(await address.delegation(q)).toEqual({ ok: true, value: { nameServers: DELEGATION } });
  });

  it("goes on past a parent NS TTL longer than 300 seconds and reports it", async () => {
    const world = parentWorld();
    world.recursive["aws.amazon.com A"] = { answers: [rr("aws.amazon.com", "A", "192.0.2.1")] };
    const server = await startFakeDns({}, splitWorld(world.recursive, world.authoritative));
    servers.push(server);
    const address = addressReader({
      aws: estateAws({ zones: [PRODUCT_ZONE] }).aws,
      region: REGION,
      account: ACCOUNT,
      dns: dnsEnvFor(server),
    });
    const q = { zone: "wardensec.example.com", whereDnsLives: "elsewhere", zoneId: PRODUCT_ZONE_ID } as const;
    expect(await address.delegation(q)).toEqual({ ok: true, value: { nameServers: DELEGATION } });
    world.authoritative["wardensec.example.com NS"] = {
      aa: false,
      authority: DELEGATION.map((ns) => rr("wardensec.example.com", "NS", ns, 172800)),
    };
    expect(await address.delegation(q)).toEqual({
      ok: true,
      value: { nameServers: DELEGATION, parentNsTtl: 172800 },
    });
  });

  it("asks the resolvers for an elsewhere delegation, which DoH cannot ask the parent's servers for", async () => {
    const aws = estateAws({ zones: [PRODUCT_ZONE] });
    const address = addressReader({
      aws: aws.aws,
      region: REGION,
      account: ACCOUNT,
      dns: await deadNetwork("nxdomain"),
      https: httpsDnsEnv(dohPost(world)),
    });
    const read = await address.delegation({
      zone: "wardensec.example.com",
      whereDnsLives: "elsewhere",
      zoneId: PRODUCT_ZONE_ID,
    });
    expect(read).toEqual({ ok: true, value: { nameServers: DELEGATION } });
  });
});
