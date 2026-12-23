import { describe, expect, it } from "vitest";
import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllPages, PAGED_OPERATIONS } from "./aws-call.js";

// callAllPages: every page of a listing, over a fake that answers a first part and a next. The caller's schema names
// none of the continuation fields, as most do not, and the listing is still read whole.

type Answer = Record<string, unknown>;

/** A caller whose answers are scripted, parsed by the schema it is given as the real door parses. */
function pagedFake(answers: readonly Answer[]) {
  const calls: Record<string, unknown>[] = [];
  const aws: AwsCaller = {
    call: async (_service, _action, input, output) => {
      calls.push({ ...input });
      const answer = answers[Math.min(calls.length - 1, answers.length - 1)];
      return output.parse(await Promise.resolve(answer));
    },
  };
  return { aws, calls };
}

const Accounts = z.object({ Accounts: z.array(z.object({ Id: z.string() })).optional() });
const ids = (pages: readonly z.infer<typeof Accounts>[]) => pages.flatMap((p) => (p.Accounts ?? []).map((a) => a.Id));

describe("callAllPages", () => {
  it("reads a NextToken listing across two pages, handing the first page's token to the second request", async () => {
    const f = pagedFake([{ Accounts: [{ Id: "1" }], NextToken: "t2" }, { Accounts: [{ Id: "2" }] }]);
    const pages = await callAllPages(f.aws, "organizations", "ListAccounts", { MaxResults: 20 }, Accounts);
    expect(ids(pages)).toEqual(["1", "2"]);
    expect(f.calls).toEqual([{ MaxResults: 20 }, { MaxResults: 20, NextToken: "t2" }]);
  });

  it("reads a lower-case nextToken listing (EKS)", async () => {
    const f = pagedFake([{ clusters: ["a"], nextToken: "n" }, { clusters: ["b"] }]);
    const pages = await callAllPages(
      f.aws,
      "eks",
      "ListClusters",
      {},
      z.object({ clusters: z.array(z.string()).optional() }),
    );
    expect(pages.flatMap((p) => p.clusters ?? [])).toEqual(["a", "b"]);
    expect(f.calls[1]).toEqual({ nextToken: "n" });
  });

  it("reads IAM's IsTruncated and Marker, and stops at the page that is not truncated", async () => {
    const f = pagedFake([
      { Roles: [{ RoleName: "a" }], IsTruncated: true, Marker: "m1" },
      { Roles: [{ RoleName: "b" }], IsTruncated: true, Marker: "m2" },
      { Roles: [{ RoleName: "c" }], IsTruncated: false },
    ]);
    const pages = await callAllPages(
      f.aws,
      "iam",
      "ListRoles",
      { PathPrefix: "/" },
      z.object({ Roles: z.array(z.object({ RoleName: z.string() })).optional() }),
    );
    expect(pages.flatMap((p) => (p.Roles ?? []).map((r) => r.RoleName))).toEqual(["a", "b", "c"]);
    expect(f.calls).toEqual([
      { PathPrefix: "/" },
      { PathPrefix: "/", Marker: "m1" },
      { PathPrefix: "/", Marker: "m2" },
    ]);
  });

  it("continues Route 53 by the name and the zone id together", async () => {
    const f = pagedFake([
      { HostedZones: [{ Id: "Z1" }], IsTruncated: true, NextDNSName: "b.example.", NextHostedZoneId: "Z2" },
      { HostedZones: [{ Id: "Z2" }], IsTruncated: false },
    ]);
    const pages = await callAllPages(
      f.aws,
      "route53",
      "ListHostedZonesByName",
      { DNSName: "a.example." },
      z.object({ HostedZones: z.array(z.object({ Id: z.string() })).optional() }),
    );
    expect(pages.flatMap((p) => (p.HostedZones ?? []).map((z) => z.Id))).toEqual(["Z1", "Z2"]);
    expect(f.calls[1]).toEqual({ DNSName: "b.example.", HostedZoneId: "Z2" });
  });

  it("refuses a page that says it is the last and still names where to go on, as an incomplete read", async () => {
    for (const page of [
      { Users: [], IsTruncated: false, Marker: "m" },
      { Users: [], IsTruncated: false, NextToken: "t" },
      { Users: [] },
    ]) {
      const f = pagedFake([page]);
      await expect(
        callAllPages(f.aws, "iam", "ListUsers", {}, z.object({ Users: z.array(z.unknown()).optional() })),
      ).rejects.toMatchObject({ code: "MalformedPage" });
    }
    const s3 = pagedFake([{ IsTruncated: false, NextKeyMarker: "k", NextVersionIdMarker: "v" }]);
    await expect(callAllPages(s3.aws, "s3", "ListObjectVersions", { Bucket: "b" }, z.object({}))).rejects.toMatchObject(
      {
        code: "MalformedPage",
      },
    );
    // An echo of the request's own marker is not a next page.
    const r53 = pagedFake([{ HostedZones: [], IsTruncated: false, Marker: "asked" }]);
    await expect(
      callAllPages(r53.aws, "route53", "ListHostedZones", { Marker: "asked" }, z.object({})),
    ).resolves.toHaveLength(1);
  });

  it("refuses a page that says more remains and not where", async () => {
    const f = pagedFake([{ Users: [], IsTruncated: true }]);
    await expect(
      callAllPages(f.aws, "iam", "ListUsers", {}, z.object({ Users: z.array(z.unknown()).optional() })),
    ).rejects.toMatchObject({ code: "MalformedPage" });
  });

  it("refuses a listing that repeats a continuation, and one past its page bound, whole", async () => {
    const loop = pagedFake([{ NextToken: "same" }]);
    await expect(callAllPages(loop.aws, "organizations", "ListAccounts", {}, Accounts)).rejects.toMatchObject({
      code: "PageLoop",
    });
    let n = 0;
    const endless: AwsCaller = {
      call: (_s, _a, _i, output) => {
        n += 1;
        return Promise.resolve(output.parse({ NextToken: `t${n}` }));
      },
    };
    await expect(
      callAllPages(endless, "organizations", "ListAccounts", {}, Accounts, { maxPages: 3 }),
    ).rejects.toMatchObject({ code: "PageLimit" });
    expect(n).toBe(3);
  });

  it("fails the whole listing when a later page fails, never returning the pages before it", async () => {
    let n = 0;
    const aws: AwsCaller = {
      call: (service, action, _i, output) => {
        n += 1;
        if (n === 2) return Promise.reject(new AwsCallError(service, action, "Throttling", 400));
        return Promise.resolve(output.parse({ Accounts: [{ Id: "1" }], NextToken: "t" }));
      },
    };
    await expect(callAllPages(aws, "organizations", "ListAccounts", {}, Accounts)).rejects.toMatchObject({
      code: "Throttling",
    });
  });

  it("will not page an operation with no next page, or one it does not know", async () => {
    const f = pagedFake([{}]);
    for (const [service, action] of [
      ["cloudformation", "DescribeStackResources"],
      ["sts", "GetCallerIdentity"],
    ] as const) {
      await expect(callAllPages(f.aws, service, action, {}, z.object({}))).rejects.toMatchObject({
        code: "NotPaged",
      });
    }
    expect(f.calls).toEqual([]);
  });
});

describe("the table of paged operations", () => {
  it("names a continuation for every operation but the capped one, and bounds the capped one", () => {
    for (const [key, op] of Object.entries(PAGED_OPERATIONS)) {
      if (op.capped !== undefined) {
        expect(op.continuation, key).toEqual([]);
        expect(op.capped, key).toBeGreaterThan(0);
      } else {
        expect(op.continuation.length, key).toBeGreaterThan(0);
      }
      expect(key, key).toMatch(/^[a-z0-9-]+:[A-Z][A-Za-z0-9]+$/);
    }
    expect(PAGED_OPERATIONS["cloudformation:DescribeStackResources"]?.capped).toBe(100);
  });
});
