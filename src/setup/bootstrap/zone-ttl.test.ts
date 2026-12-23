import { globSync, readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { shippedTemplate } from "../../../tools/release/shipped.js";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { DELEGATION_TTL_SECONDS, listDnsRecords } from "../../install/dns-records.js";
import { ACCOUNT, dnsEnvFor, parentWorld, REGION } from "../../launch/__fixtures__/aws.js";
import { type FakeDnsServer, rr, splitWorld, startFakeDns } from "../../launch/__fixtures__/dns-server.js";
import { parseTemplateStrict } from "../../release/canon.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { bootstrapEstate, ESTATE_ACCOUNT } from "../__fixtures__/bootstrap-estate.js";
import { verifiedWith } from "../__fixtures__/verified.js";
import { addressReader } from "../address.js";
import { dnsChangeJournal } from "../dns-change-journal.js";
import { awaitDelegation } from "../go.js";
import { type A02Input, runA02 } from "./index.js";

const enc = (s: string) => new TextEncoder().encode(s);
const BASE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base\nResources: {}\n");
const GATE = readFileSync("infra/cloudformation/wardensec-gate.yaml");
const DEPLOY = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: base deploy\nResources: {}\n");
const STORE = enc("AWSTemplateFormatVersion: '2010-09-09'\nDescription: release store\nResources: {}\n");
const ZIP = enc("PK gate zip bytes");
const ZONE = "wardensec.example.com";
const ADMIN = `arn:aws:iam::${ESTATE_ACCOUNT}:role/Admin`;
const SERVERS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"];

const FILES: Record<string, Uint8Array> = {
  "wardensec-base.yaml": BASE,
  "wardensec-base-sign-in.yaml": enc("Resources: {}\n"),
  "wardensec-boundaries.yaml": enc("Resources: {}\n"),
  "wardensec-base-deploy.yaml": DEPLOY,
  "wardensec-release.yaml": STORE,
  "wardensec-gate.yaml": GATE,
  "wardensec-gate.zip": ZIP,
};

const release = verifiedWith(
  Object.fromEntries(
    Object.entries(FILES).map(([name, bytes]) => [
      name,
      { bytes, delivery: name === "wardensec-gate.yaml" || name.endsWith(".zip") ? ["bucket"] : ["inline"] },
    ]),
  ),
);

const input = (publicZoneName: string, extraBase: Record<string, string> = {}): A02Input => ({
  release,
  read: (name) => FILES[name] ?? null,
  account: ESTATE_ACCOUNT,
  principalArn: ADMIN,
  base: {
    ConsoleHostname: `console.${ZONE}`,
    SigningHostname: `sign.${ZONE}`,
    PublicZoneName: publicZoneName,
    InstallerTrust: "iam-role",
    InstallerPrincipals: ADMIN,
    NodeRoleArn: "",
    ...extraBase,
  },
  gate: {
    ClusterName: "demo",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
    S3PrefixListId: "pl-6ea54007",
    OwnerEmail: "owner@example.com",
  },
  drawInstallId: () => "abcd2345",
});

const deps = (aws: ReturnType<typeof bootstrapEstate>["aws"]) => ({
  aws,
  dnsChanges: dnsChangeJournal(makeTempDir("apex-change-")),
  window: new WindowWorld().port(),
  region: "us-east-1",
  confirm: vi.fn(async () => true),
  sleep: () => Promise.resolve(),
});

const servers: FakeDnsServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

describe("created public hosted zone apex NS TTL", () => {
  it("sets a 172800-second apex NS TTL to 300 seconds under the fresh base approval, prints only the parent ask at A09, and passes the address check", async () => {
    const e = bootstrapEstate();
    expect(e.publicZoneTtl()).toBe(172800);
    const d = deps(e.aws);
    const out = await runA02(d, input(ZONE));
    expect(out.state).toBe("done");
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);

    const changeCalls = e.aws.calls.filter((c) => c.service === "route53" && c.action === "ChangeResourceRecordSets");
    expect(changeCalls).toHaveLength(1);
    expect(changeCalls[0]?.input).toMatchObject({
      HostedZoneId: "Z0ESTATEPUBLICZONE1",
      ChangeBatch: {
        Changes: [
          {
            Action: "DELETE",
            ResourceRecordSet: {
              Name: `${ZONE}.`,
              Type: "NS",
              TTL: 172800,
              ResourceRecords: SERVERS.map((Value) => ({ Value })),
            },
          },
          {
            Action: "CREATE",
            ResourceRecordSet: {
              Name: `${ZONE}.`,
              Type: "NS",
              TTL: DELEGATION_TTL_SECONDS,
              ResourceRecords: SERVERS.map((Value) => ({ Value })),
            },
          },
        ],
      },
    });
    // Setting the zone's apex NS TTL did not add an extra confirmation prompt.
    expect(d.confirm).toHaveBeenCalledTimes(7);

    // Now run A09 against the exact Route 53 zone A02 updated: first before parent NS records exist, then after.
    const world = parentWorld({ delegation: null });
    world.recursive["aws.amazon.com A"] = { answers: [rr("aws.amazon.com", "A", "192.0.2.1")] };
    const server = await startFakeDns({}, splitWorld(world.recursive, world.authoritative));
    servers.push(server);

    const base = e.stacks.get("wardensec-base");
    const zoneId = base?.outputs.CreatedPublicZoneId ?? "";
    expect(zoneId).toBe("Z0ESTATEPUBLICZONE1");
    expect(await listDnsRecords(e.aws, zoneId)).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ Name: `${ZONE}.`, Type: "NS", TTL: DELEGATION_TTL_SECONDS }),
        expect.objectContaining({ Name: `${ZONE}.`, Type: "SOA", TTL: 900 }),
      ]),
    );

    const readAws: AwsCaller = {
      call: (service, action, params, schema, opts) => {
        if (service === "route53" && action === "GetHostedZone") {
          return Promise.resolve(
            schema.parse({
              HostedZone: { Id: `/hostedzone/${zoneId}`, Name: `${ZONE}.` },
              DelegationSet: { NameServers: SERVERS },
            }),
          );
        }
        return e.aws.call(service, action, params, schema, opts);
      },
    };

    const reader = addressReader({ aws: readAws, region: REGION, account: ACCOUNT, dns: dnsEnvFor(server) });
    const said: string[] = [];
    let polls = 0;
    const ok = await awaitDelegation({
      zone: ZONE,
      read: async () => {
        polls += 1;
        if (polls === 2) {
          world.authoritative[`${ZONE} NS`] = {
            aa: false,
            authority: SERVERS.map((ns) => rr(ZONE, "NS", ns, DELEGATION_TTL_SECONDS)),
          };
          world.recursive[`${ZONE} NS`] = {
            answers: SERVERS.map((ns) => rr(ZONE, "NS", ns, DELEGATION_TTL_SECONDS)),
          };
        }
        const r = await reader.delegation({ zone: ZONE, whereDnsLives: "elsewhere", zoneId, polling: true });
        return r.ok
          ? { ok: true, ...(r.value.parentNsTtl === undefined ? {} : { parentNsTtl: r.value.parentNsTtl }) }
          : { ok: false, why: r.why };
      },
      nameServers: async () => SERVERS,
      sleep: async () => undefined,
      now: () => polls * 1000,
      say: (lines) => void said.push(...lines),
      pollMs: 30_000,
      waitMs: 120_000,
    });

    expect(ok).toBe(true);
    const printed = said.join("\n");
    expect(printed).toContain(`Add these four NS records for ${ZONE} at the parent DNS provider with TTL 300 seconds.`);
    expect(printed).not.toContain("apex NS TTL");
    expect(printed).not.toContain("Route 53 zone’s");
  });

  it("waits for its own NS change to reach INSYNC before sign-in provisioning", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    let reads = 0;
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "GetChange") {
        expect(params.Id).toBe("/change/C1");
        expect(e.stacks.size).toBe(1);
        return Promise.resolve(
          schema.parse({ ChangeInfo: { Id: params.Id, Status: ++reads === 3 ? "INSYNC" : "PENDING" } }),
        );
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    expect((await runA02(deps(e.aws), input(ZONE))).state).toBe("done");
    expect(reads).toBe(3);
  });
  it("updates only the apex NS record when SOA, A and child NS records are present", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const childServers = ["ns-10.awsdns-10.org", "ns-11.awsdns-11.co.uk", "ns-12.awsdns-12.com", "ns-13.awsdns-13.net"];
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ListResourceRecordSets") {
        return Promise.resolve(
          schema.parse({
            ResourceRecordSets: [
              { Name: `${ZONE}.`, Type: "A", TTL: 60, ResourceRecords: [{ Value: "198.51.100.10" }] },
              {
                Name: `${ZONE}.`,
                Type: "NS",
                TTL: e.publicZoneTtl(),
                ResourceRecords: SERVERS.map((Value) => ({ Value })),
              },
              {
                Name: `${ZONE}.`,
                Type: "SOA",
                TTL: 900,
                ResourceRecords: [{ Value: `${SERVERS[0]}. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400` }],
              },
              {
                Name: `sub.${ZONE}.`,
                Type: "NS",
                TTL: 60,
                ResourceRecords: childServers.map((Value) => ({ Value })),
              },
            ],
            IsTruncated: false,
          }),
        );
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;

    const out = await runA02(deps(e.aws), input(ZONE));
    expect(out.state).toBe("done");
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);
    const changeCalls = e.aws.calls.filter((c) => c.service === "route53" && c.action === "ChangeResourceRecordSets");
    expect(changeCalls).toHaveLength(1);
    expect(changeCalls[0]?.input).toMatchObject({
      HostedZoneId: "Z0ESTATEPUBLICZONE1",
      ChangeBatch: {
        Changes: [
          {
            Action: "DELETE",
            ResourceRecordSet: {
              Name: `${ZONE}.`,
              Type: "NS",
              TTL: 172800,
              ResourceRecords: SERVERS.map((Value) => ({ Value })),
            },
          },
          {
            Action: "CREATE",
            ResourceRecordSet: {
              Name: `${ZONE}.`,
              Type: "NS",
              TTL: DELEGATION_TTL_SECONDS,
              ResourceRecords: SERVERS.map((Value) => ({ Value })),
            },
          },
        ],
      },
    });
  });

  it("accepts the exact target when Route 53 applies the batch but its change ID is lost", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const attempts: unknown[] = [];
    e.aws.call = (async (service, action, params, schema, opts) => {
      const response = await call(service, action, params, schema, opts);
      if (service === "route53" && action === "ChangeResourceRecordSets") {
        attempts.push(opts?.singleAttempt);
        throw new Error("Connection reset");
      }
      return response;
    }) as typeof e.aws.call;
    expect(await runA02(deps(e.aws), input(ZONE))).toMatchObject({
      state: "done",
    });
    expect(attempts).toEqual([true]);
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);
  });

  it.each([true, false])("resumes the apex change with a visible TTL and a lost reply of %s", async (lost) => {
    const e = bootstrapEstate();
    const journal = makeTempDir("apex-resume-");
    const run = () => runA02({ ...deps(e.aws), dnsChanges: dnsChangeJournal(journal) }, input(ZONE));
    const call = e.aws.call.bind(e.aws);
    let pending = true;
    let writes = 0;
    e.aws.call = (async (service, action, params, schema, opts) => {
      const response = await call(service, action, params, schema, opts);
      if (action === "ChangeResourceRecordSets" && ++writes === 1 && lost) throw new Error("Connection reset");
      if (action === "GetChange" && pending) return schema.parse({ ChangeInfo: { Id: params.Id, Status: "PENDING" } });
      return response;
    }) as typeof e.aws.call;
    expect((await run()).state).toBe(lost ? "done" : "refused");
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);
    expect((await run()).state).toBe(lost ? "done" : "refused");
    expect(writes).toBe(1);
    pending = false;
    expect((await run()).state).toBe("done");
    expect(writes).toBe(1);
  });

  it("retries the original apex batch after a lost request that never reached Route 53", async () => {
    const e = bootstrapEstate();
    const dir = makeTempDir("apex-intent-");
    const run = () => runA02({ ...deps(e.aws), dnsChanges: dnsChangeJournal(dir) }, input(ZONE));
    const call = e.aws.call.bind(e.aws);
    e.aws.call = ((service, action, params, schema, opts) => {
      if (action === "ChangeResourceRecordSets") return Promise.reject(new Error("Connection reset"));
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    expect((await run()).state).toBe("refused");
    const [path] = globSync("dns-changes/*", { cwd: dir });
    const ns = { Name: `${ZONE}.`, Type: "NS", ResourceRecords: SERVERS.map((Value) => ({ Value })) };
    const approved = [
      { Action: "DELETE", ResourceRecordSet: { ...ns, TTL: 172800 } },
      { Action: "CREATE", ResourceRecordSet: { ...ns, TTL: DELEGATION_TTL_SECONDS } },
    ];
    expect(JSON.parse(readFileSync(`${dir}/${path}`, "utf8"))).toEqual(approved);
    e.aws.call = call;
    e.setPublicZoneServers([...SERVERS].reverse());
    expect((await run()).state).toBe("done");
    expect(e.aws.calls.find((c) => c.action === "ChangeResourceRecordSets")?.input.ChangeBatch).toMatchObject({
      Changes: approved,
    });
  });

  it.each(["reordered", "changed", "extra", "different TTL"] as const)(
    "recovers the approved NS multiset after a lost reply (%s)",
    async (scenario) => {
      const e = bootstrapEstate();
      const journal = dnsChangeJournal(makeTempDir("apex-multiset-"));
      const run = () => runA02({ ...deps(e.aws), dnsChanges: journal }, input(ZONE));
      const call = e.aws.call.bind(e.aws);
      let unread = false;
      e.aws.call = (async (service, action, params, schema, opts) => {
        if (action === "ListResourceRecordSets" && unread) {
          unread = false;
          throw new Error("read interrupted");
        }
        const response = await call(service, action, params, schema, opts);
        if (action === "ChangeResourceRecordSets") {
          unread = true;
          throw new Error("reply lost");
        }
        return response;
      }) as typeof e.aws.call;
      expect((await run()).state).toBe("refused");
      const reordered = [...SERVERS].reverse().map((s) => s.toUpperCase() + ".");
      if (scenario === "changed") reordered[0] = "ns-changed.example.";
      if (scenario === "extra") reordered.push(reordered[0] ?? "");
      if (scenario === "different TTL") e.setPublicZoneTtl(60);
      e.setPublicZoneServers(reordered);
      const resumed = await run();
      expect(resumed.state).toBe(scenario === "reordered" ? "done" : "refused");
      expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toHaveLength(1);
    },
  );

  it("preserves a later TTL edit after losing the original reply", async () => {
    const e = bootstrapEstate();
    const journal = makeTempDir("apex-edited-");
    const run = () => runA02({ ...deps(e.aws), dnsChanges: dnsChangeJournal(journal) }, input(ZONE));
    const call = e.aws.call.bind(e.aws);
    e.aws.call = (async (service, action, params, schema, opts) => {
      const response = await call(service, action, params, schema, opts);
      if (action === "ChangeResourceRecordSets") throw new Error("Connection reset");
      return response;
    }) as typeof e.aws.call;
    expect((await run()).state).toBe("done");
    e.setPublicZoneTtl(60);
    e.aws.call = call;
    expect(await run()).toMatchObject({ state: "refused", detail: expect.stringContaining("approved change") });
    expect(e.publicZoneTtl()).toBe(60);
  });

  it("reports the original record after Route 53 refuses the change", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const actions: string[] = [];
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53") actions.push(action);
      if (service === "route53" && action === "ChangeResourceRecordSets") {
        throw new AwsCallError(service, action, "AccessDenied", 403, "Denied");
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    expect(await runA02(deps(e.aws), input(ZONE))).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_ZONE_TTL",
      detail: expect.stringContaining("unchanged at 172800 seconds"),
    });
    expect(actions.slice(-2)).toEqual(["ChangeResourceRecordSets", "ListResourceRecordSets"]);
  });

  it("preserves a name server changed between the final read and the TTL write", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    const changed = [...SERVERS.slice(0, 3), "ns-99.awsdns-99.net"];
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ChangeResourceRecordSets") e.setPublicZoneServers(changed);
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;
    const result = await runA02(deps(e.aws), input(ZONE));
    expect(result).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_ZONE_TTL",
      detail: `The apex NS record for ${ZONE} in Route 53 zone Z0ESTATEPUBLICZONE1 changed since it was read and differs from the approved update.`,
    });
    const actions = e.aws.calls.filter((c) => c.service === "route53").map((c) => c.action);
    expect(actions.filter((action) => action === "ChangeResourceRecordSets")).toHaveLength(1);
    expect(actions.slice(-2)).toEqual(["ChangeResourceRecordSets", "ListResourceRecordSets"]);
    expect(await listDnsRecords(e.aws, "Z0ESTATEPUBLICZONE1")).toContainEqual({
      Name: `${ZONE}.`,
      Type: "NS",
      TTL: 172800,
      ResourceRecords: changed.map((Value) => ({ Value })),
    });
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
  });

  it("skips writing when the created zone already has a 300-second apex NS TTL", async () => {
    const e = bootstrapEstate();
    e.setPublicZoneTtl(DELEGATION_TTL_SECONDS);
    const out = await runA02(deps(e.aws), input(ZONE));
    expect(out.state).toBe("done");
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    expect(e.aws.calls.filter((c) => c.action === "ListResourceRecordSets")).toHaveLength(1);
  });

  it("makes no Route 53 calls when the customer brings an existing Route 53 zone", async () => {
    const e = bootstrapEstate();
    const out = await runA02(deps(e.aws), input("", { ExistingPublicZoneId: "Z0CUSTOMERZONE1" }));
    expect(out.state).toBe("done");
    expect(e.stacks.get("wardensec-base")?.parameters.ExistingPublicZoneId).toBe("Z0CUSTOMERZONE1");
    expect(e.aws.calls.filter((c) => c.service === "route53")).toEqual([]);
  });

  it("refuses before any Route 53 call when wardensec-base does not return a valid CreatedPublicZoneId", async () => {
    for (const badZoneId of ["", "/hostedzone/Z0ESTATEPUBLICZONE1"]) {
      const e = bootstrapEstate({
        afterExecute(stack) {
          if (stack === "wardensec-base") {
            const base = e.stacks.get("wardensec-base");
            if (base) base.outputs.CreatedPublicZoneId = badZoneId;
          }
        },
      });
      const out = await runA02(deps(e.aws), input(ZONE));
      expect(out).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_OUTPUT_UNREAD",
        detail: "The administrator base did not return the created public hosted zone id.",
      });
      expect(e.aws.calls.filter((c) => c.service === "route53")).toEqual([]);
    }
  });

  it("refuses before any write when PublicZoneNameServers is empty, has 3 servers, or has duplicates", async () => {
    for (const [serversOut, expectedDetail] of [
      ["", "The administrator base did not return the created public hosted zone's name servers."],
      [
        SERVERS.slice(0, 3).join(","),
        "The administrator base did not return 4 distinct name servers for the created public hosted zone.",
      ],
      [
        [SERVERS[0], SERVERS[0]?.toUpperCase() ?? "", SERVERS[1], SERVERS[2]].join(","),
        "The administrator base did not return 4 distinct name servers for the created public hosted zone.",
      ],
    ] as const) {
      const e = bootstrapEstate({
        afterExecute(stack) {
          if (stack === "wardensec-base") {
            const base = e.stacks.get("wardensec-base");
            if (base) base.outputs.PublicZoneNameServers = serversOut;
          }
        },
      });
      const out = await runA02(deps(e.aws), input(ZONE));
      expect(out).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_OUTPUT_UNREAD",
        detail: expectedDetail,
      });
      expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    }
  });

  it("refuses before any write when the Route 53 apex NS record has a duplicate or mismatches the base output", async () => {
    for (const [records, expectedDetail] of [
      [
        [SERVERS[0] ?? "", `${(SERVERS[0] ?? "").toUpperCase()}.`, SERVERS[1] ?? "", SERVERS[2] ?? ""],
        `Route 53 zone Z0ESTATEPUBLICZONE1 did not return a single apex NS record with 4 distinct name servers for ${ZONE}.`,
      ],
      [
        [...SERVERS.slice(0, 3), "ns-99.awsdns-99.net"],
        "Route 53 zone Z0ESTATEPUBLICZONE1 apex NS records do not match the base stack's name servers.",
      ],
    ] as const) {
      const e = bootstrapEstate();
      const call = e.aws.call.bind(e.aws);
      let reads = 0;
      e.aws.call = ((service, action, params, schema, opts) => {
        if (service === "route53" && action === "ListResourceRecordSets") {
          reads++;
          return Promise.resolve(
            schema.parse({
              ResourceRecordSets: [
                {
                  Name: `${ZONE}.`,
                  Type: "NS",
                  TTL: 172800,
                  ResourceRecords: records.map((Value) => ({ Value })),
                },
              ],
              IsTruncated: false,
            }),
          );
        }
        return call(service, action, params, schema, opts);
      }) as typeof e.aws.call;

      const out = await runA02(deps(e.aws), input(ZONE));
      expect(out).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_ZONE_TTL",
        detail: expectedDetail,
      });
      expect(reads).toBe(1);
      expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    }
  });

  it("refuses PublicZoneName and ExistingPublicZoneId set together before any write and in wardensec-base.yaml", async () => {
    const e = bootstrapEstate();
    const out = await runA02(deps(e.aws), input(ZONE, { ExistingPublicZoneId: "Z0CUSTOMERZONE1" }));
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_PARAM_MISMATCH",
      detail: "The administrator base cannot set both PublicZoneName and ExistingPublicZoneId.",
    });
    expect(e.stacks.size).toBe(0);
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);

    const shipped = shippedTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml"));
    expect(shipped.byteLength).toBeLessThanOrEqual(43_008);
    const parsed = parseTemplateStrict(shipped) as { Rules?: Record<string, unknown> };
    expect(parsed.Rules?.OnePublicZoneChoice).toEqual({
      Assertions: [
        {
          Assert: {
            "Fn::Or": [
              { "Fn::Equals": [{ Ref: "PublicZoneName" }, ""] },
              { "Fn::Equals": [{ Ref: "ExistingPublicZoneId" }, ""] },
            ],
          },
          AssertDescription: "Set only one public zone choice.",
        },
      ],
    });
  });

  it("refuses before sign-in provisioning if the apex NS TTL readback stays above 300 seconds", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ChangeResourceRecordSets") {
        // Simulate a response that did not take effect on readback.
        return Promise.resolve(schema.parse({ ChangeInfo: { Id: "/change/C1", Status: "PENDING" } }));
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;

    const out = await runA02(deps(e.aws), input(ZONE));
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_ZONE_TTL",
      detail: expect.stringContaining("172800"),
    });
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
  });

  it("requires the approved NS attributes even when the returned change is INSYNC", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    let submitted = false;
    e.aws.call = (async (service, action, params, schema, opts) => {
      if (submitted && action === "ListResourceRecordSets")
        return schema.parse({
          IsTruncated: false,
          ResourceRecordSets: [
            {
              Name: ZONE.toUpperCase(),
              Type: "NS",
              TTL: DELEGATION_TTL_SECONDS,
              ResourceRecords: [...SERVERS].reverse().map((Value) => ({ Value })),
              SetIdentifier: "edited",
              Weight: 10,
            },
          ],
        });
      const out = await call(service, action, params, schema, opts);
      if (action === "ChangeResourceRecordSets") submitted = true;
      return out;
    }) as typeof e.aws.call;
    expect(await runA02(deps(e.aws), input(ZONE))).toMatchObject({
      state: "refused",
      detail: expect.stringContaining("different attributes"),
    });
  });

  it("refuses before sign-in provisioning if readback returns 300 seconds with changed name servers", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    let wrote = false;
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ChangeResourceRecordSets") {
        wrote = true;
      }
      if (service === "route53" && action === "ListResourceRecordSets" && wrote) {
        return Promise.resolve(
          schema.parse({
            ResourceRecordSets: [
              {
                Name: `${ZONE}.`,
                Type: "NS",
                TTL: DELEGATION_TTL_SECONDS,
                ResourceRecords: [...SERVERS.slice(0, 3), "ns-99.awsdns-99.net"].map((Value) => ({ Value })),
              },
            ],
            IsTruncated: false,
          }),
        );
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;

    const out = await runA02(deps(e.aws), input(ZONE));
    expect(out).toMatchObject({
      state: "refused",
      code: "BOOTSTRAP_ZONE_TTL",
      detail: `Route 53 zone Z0ESTATEPUBLICZONE1 apex NS records changed during TTL readback for ${ZONE}.`,
    });
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
  });

  it("writes no DNS on resume when run 1 stopped after pool protection and run 2 declines", async () => {
    const e = bootstrapEstate();
    const call = e.aws.call.bind(e.aws);
    e.aws.call = ((service, action, params, schema, opts) => {
      if (service === "route53" && action === "ListResourceRecordSets") {
        throw new AwsCallError("route53", "ListResourceRecordSets", "Throttling", 429);
      }
      return call(service, action, params, schema, opts);
    }) as typeof e.aws.call;

    const first = await runA02(deps(e.aws), input(ZONE));
    expect(first).toMatchObject({ state: "refused", code: "BOOTSTRAP_ZONE_TTL" });
    expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
    const updates = e.aws.calls.filter((c) => c.action === "UpdateUserPool");
    expect(updates).toHaveLength(1);
    expect(Object.hasOwn(updates[0]?.input ?? {}, "UserPoolTags")).toBe(false);
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    expect(e.publicZoneTtl()).toBe(172800);

    e.aws.call = call;
    e.aws.calls.length = 0;
    const declinedDeps = { ...deps(e.aws), confirm: vi.fn(async () => false) };
    const second = await runA02(declinedDeps, input(ZONE));
    expect(second).toMatchObject({ state: "not_executed", stack: "wardensec-base" });
    expect(declinedDeps.confirm).toHaveBeenCalledTimes(1);
    expect(declinedDeps.confirm).toHaveBeenCalledWith(
      expect.objectContaining({ stack: "wardensec-base", protectPool: true, rows: [] }),
    );
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    expect(e.publicZoneTtl()).toBe(172800);

    const third = await runA02(deps(e.aws), input(ZONE));
    expect(third.state).toBe("done");
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);
  });

  it("rechecks the apex name servers and TTL after the administrator approves a resumed write", async () => {
    for (const drift of ["name servers", "TTL"]) {
      const e = bootstrapEstate();
      const first = deps(e.aws);
      first.confirm.mockResolvedValueOnce(true).mockResolvedValueOnce(false);
      expect((await runA02(first, input(ZONE))).state).toBe("not_executed");
      expect([...e.stacks.keys()]).toEqual(["wardensec-base"]);
      e.setPublicZoneTtl(172800);
      e.aws.calls.length = 0;
      const resumed = deps(e.aws);
      resumed.confirm.mockImplementationOnce(() => {
        if (drift === "TTL") e.setPublicZoneTtl(86400);
        else e.setPublicZoneServers([...SERVERS.slice(0, 3), "ns-99.awsdns-99.net"]);
        return Promise.resolve(true);
      });

      const out = await runA02(resumed, input(ZONE));
      expect(out).toMatchObject({
        state: "refused",
        code: "BOOTSTRAP_ZONE_TTL",
        detail:
          drift === "TTL"
            ? `Route 53 zone Z0ESTATEPUBLICZONE1 apex NS TTL changed to 86400 seconds before the update for ${ZONE}.`
            : "Route 53 zone Z0ESTATEPUBLICZONE1 apex NS records do not match the base stack's name servers.",
      });
      expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    }
  });

  it("never writes on a settled install with TTL 172800 and reports the zone's TTL", async () => {
    const e = bootstrapEstate();
    expect((await runA02(deps(e.aws), input(ZONE))).state).toBe("done");
    expect(e.publicZoneTtl()).toBe(DELEGATION_TTL_SECONDS);

    e.setPublicZoneTtl(172800);
    e.aws.calls.length = 0;
    const d = deps(e.aws);
    const out = await runA02(d, input(ZONE));
    expect(e.aws.calls.filter((c) => c.action === "ChangeResourceRecordSets")).toEqual([]);
    expect(e.publicZoneTtl()).toBe(172800);
    expect(d.confirm).not.toHaveBeenCalled();
    expect(out).toEqual({
      state: "refused",
      steps: [{ stack: "wardensec-base", state: "already" }],
      code: "BOOTSTRAP_ZONE_TTL",
      detail: `Route 53 zone Z0ESTATEPUBLICZONE1 has an apex NS TTL of 172800 seconds for ${ZONE} (expected ${DELEGATION_TTL_SECONDS} seconds or less); lower it in Route 53 before running setup again.`,
    });
  });
});
