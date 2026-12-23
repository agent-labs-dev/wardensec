import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { addressGuard } from "../src/verifier/actions/ipset.js";
import AWS_RANGES from "../src/verifier/data/aws-ranges.json" with { type: "json" };
import SHARED from "../src/verifier/data/shared-egress.json" with { type: "json" };
import { BAKED, bakedIntact } from "../src/verifier/steps.js";
import {
  AWS_RANGES_FILE,
  awsSnapshotFrom,
  canonicalCidr,
  checkAwsRanges,
  checkSharedEgress,
  main,
  releaseListIssues,
  SHARED_EGRESS_FILE,
} from "./check-ip-ranges.js";
import { CGNAT_SHARED_SPACE, parseAddressList, SharedEgressError, sharedEgressFrom } from "./shared-egress.js";

// The release-pinned lists the address guards read are well formed: pinned with AWS's own sync token and date, or empty
// and unpinned (the guards then refuse every address). The snapshot is made from a copy of AWS's published file the
// release job fetched; nothing here fetches.

const PUBLISHED = {
  syncToken: "1760918400",
  createDate: "2026-10-20-00-00-00",
  prefixes: [
    { ip_prefix: "3.5.140.0/22", region: "ap-northeast-2", service: "AMAZON" },
    { ip_prefix: "3.5.140.0/22", region: "ap-northeast-2", service: "S3" },
    { ip_prefix: "13.34.37.64/27", region: "ap-southeast-4", service: "AMAZON" },
  ],
  ipv6_prefixes: [{ ipv6_prefix: "2600:1f00:c000::/40", region: "us-west-1", service: "AMAZON" }],
};

describe("the release's pinned lists", () => {
  it("are well formed as shipped", () => {
    expect(checkAwsRanges(AWS_RANGES)).toEqual([]);
    expect(checkSharedEgress(SHARED)).toEqual([]);
    const out: string[] = [];
    expect(main([], (s) => void out.push(s))).toBe(0);
    expect(out.join("")).toMatch(/0 issue/);
  });

  it("refuse a list off its shape: unsorted, repeated, not canonical, wrong family, ranges without a pin", () => {
    const pinned = { ...AWS_RANGES, syncToken: "1", createDate: "2026-10-20-00-00-00" };
    expect(checkAwsRanges({ ...pinned, ipv4: ["3.0.0.0/8", "10.0.0.0/8"] })).toContain(
      "ipv4 is not sorted without repeats",
    );
    expect(checkAwsRanges({ ...pinned, ipv4: ["3.0.0.0/8", "3.0.0.0/8"] })).toContain(
      "ipv4 is not sorted without repeats",
    );
    expect(checkAwsRanges({ ...pinned, ipv4: ["3.0.0.1/8"] }).length).toBeGreaterThan(0);
    expect(checkAwsRanges({ ...pinned, ipv4: ["2600::/40"] }).length).toBeGreaterThan(0);
    // the shipped snapshot is pinned now, so the unpinned case is built here.
    const unpinned = { ...AWS_RANGES, syncToken: null, createDate: null, ipv6: [] };
    expect(checkAwsRanges({ ...unpinned, ipv4: ["3.0.0.0/8"] })).toContain("an unpinned snapshot carries ranges");
    expect(checkAwsRanges({ ...pinned, source: "https://example.invalid/r.json" }).length).toBeGreaterThan(0);
    expect(checkSharedEgress({ ...SHARED, ranges: SHARED.ranges.slice(1) }).length).toBeGreaterThan(0);
    expect(
      checkSharedEgress({
        ...SHARED,
        pinned: null,
        ranges: [
          { ...SHARED.ranges[0], ipv4: ["198.51.100.0/24"] },
          ...SHARED.ranges.slice(1).map((r) => ({ ...r, ipv4: [], ipv6: [] })),
        ],
      }),
    ).toContain("an unpinned list carries ranges");
  });

  it("makes a pinned snapshot from AWS's published file, canonical and without repeats", () => {
    const snap = awsSnapshotFrom(PUBLISHED);
    expect(snap).toMatchObject({
      syncToken: "1760918400",
      createDate: "2026-10-20-00-00-00",
      ipv4: ["13.34.37.64/27", "3.5.140.0/22"],
      ipv6: ["2600:1f00:c000::/40"],
    });
    expect(checkAwsRanges(snap)).toEqual([]);
    expect(() => awsSnapshotFrom({ ...PUBLISHED, prefixes: [{ ip_prefix: "not a prefix" }] })).toThrow();
    expect(canonicalCidr("2600:1F00:C000:0000::/40")).toBe("2600:1f00:c000::/40");
    expect(canonicalCidr("10.0.0.0")).toBeNull();
  });

  it("writes the snapshot with --aws, and the check then passes", () => {
    const root = makeTempDir("wd-ranges-");
    mkdirSync(join(root, "src/verifier/data"), { recursive: true });
    writeFileSync(join(root, SHARED_EGRESS_FILE), JSON.stringify(SHARED));
    const src = join(root, "ip-ranges.json");
    writeFileSync(src, JSON.stringify(PUBLISHED));
    expect(main(["--aws", src], () => undefined, root)).toBe(0);
    expect(JSON.parse(readFileSync(join(root, AWS_RANGES_FILE), "utf8")).syncToken).toBe("1760918400");
    expect(main([], () => undefined, root)).toBe(0);
  });
});

// (wiring audit 2): the release pins both lists, so Defend's address guards judge an address instead of refusing every
// one. The shared list comes from copies of public lists through tools/shared-egress.ts; the release build refuses a
// list that is unpinned, malformed, or not the hash the verifier's baked-data step pins.
describe("the pinned lists a release ships", () => {
  it("are pinned as shipped, and are the verifier's baked pins", () => {
    expect(AWS_RANGES.syncToken).not.toBeNull();
    expect(SHARED.pinned).not.toBeNull();
    expect(releaseListIssues()).toEqual([]);
    expect(bakedIntact()).toBe(true);
    const out: string[] = [];
    expect(main(["--release"], (s) => void out.push(s))).toBe(0);
  });

  it("the guards now pass an ordinary address and still refuse AWS's, a shared exit and carrier NAT", () => {
    const ctx = { own: [], keepers: [] };
    const anExit = ((SHARED.ranges[0] as { ipv4: string[] }).ipv4[0] as string).split("/")[0] as string;
    const anAws = (AWS_RANGES.ipv4[0] as string).split("/")[0] as string;
    expect(addressGuard("198.50.113.9/32", ctx)).toBeNull();
    expect(addressGuard("192.0.2.10/32", ctx)).toBe("non_public_address");
    expect(addressGuard(`${anAws}/32`, ctx)).toBe("aws_address");
    expect(addressGuard(`${anExit}/32`, ctx)).toBe("shared_address");
    expect(addressGuard("100.64.1.1/32", ctx)).toBe("shared_address");
  });

  it("refuses an unpinned list, and a list that is not the verifier's pin", () => {
    const root = makeTempDir("wd-ranges-");
    mkdirSync(join(root, "src/verifier/data"), { recursive: true });
    writeFileSync(join(root, AWS_RANGES_FILE), JSON.stringify(AWS_RANGES));
    const unpinned = { ...SHARED, pinned: null, ranges: SHARED.ranges.map((r) => ({ ...r, ipv4: [], ipv6: [] })) };
    writeFileSync(join(root, SHARED_EGRESS_FILE), JSON.stringify(unpinned));
    const issues = releaseListIssues(root);
    expect(issues).toContain(`${SHARED_EGRESS_FILE}: not pinned`);
    expect(issues).toContain(`${SHARED_EGRESS_FILE}: not the verifier's baked pin (src/verifier/steps.ts BAKED)`);
    expect(issues.some((i) => i.startsWith(AWS_RANGES_FILE))).toBe(false);
    expect(main(["--release"], () => undefined, root)).toBe(1);
    writeFileSync(join(root, SHARED_EGRESS_FILE), JSON.stringify(SHARED));
    expect(
      releaseListIssues(
        root,
        BAKED.map((b) => ({ ...b, sha256: "0".repeat(64) })),
      ),
    ).toHaveLength(2);
  });

  it("parses a list: one address or CIDR per line or CSV field, merged, canonical, in byte order", () => {
    const l = parseAddressList(
      "# exits\n10.0.0.1\n10.0.0.0\n10.0.0.2,GB,London\n10.0.0.3\n\n2001:db8::1\n2001:db8:0:0::/127\n9.9.9.9/24\n",
      "t",
    );
    expect(l.ipv4).toEqual(["10.0.0.0/30", "9.9.9.0/24"]);
    expect(l.ipv6).toEqual(["2001:db8::/127"]);
  });

  it("refuses a list by line on its first line that is not an address", () => {
    expect(() => parseAddressList("10.0.0.1\nrelay-01.example\n", "consumer_vpn")).toThrow(
      new SharedEgressError("consumer_vpn: line 2 is not an address or CIDR"),
    );
  });

  it("always lists RFC 6598's carrier NAT space, and refuses a category with no address", () => {
    const snap = sharedEgressFrom("2026-10-23", {
      anonymity_exits: "198.51.100.7\n",
      consumer_vpn: "203.0.113.0/25\n2001:db8:1::5\n",
      private_relay: "192.0.2.128/26,GB\n",
    });
    expect(checkSharedEgress(snap)).toEqual([]);
    const ranges = snap.ranges as { name: string; ipv4: string[] }[];
    expect(ranges.find((r) => r.name === "mobile_cgnat")?.ipv4).toEqual([CGNAT_SHARED_SPACE]);
    expect(() =>
      sharedEgressFrom("2026-10-23", { anonymity_exits: "", consumer_vpn: "1.1.1.1", private_relay: "2.2.2.2" }),
    ).toThrow(/anonymity_exits: the list names no address/);
    expect(() =>
      sharedEgressFrom("today", { anonymity_exits: "1.1.1.1", consumer_vpn: "1.1.1.1", private_relay: "2.2.2.2" }),
    ).toThrow(/pinned is a date/);
  });

  it("writes the shared list with --shared, and the check then passes", () => {
    const root = makeTempDir("wd-ranges-");
    mkdirSync(join(root, "src/verifier/data"), { recursive: true });
    writeFileSync(join(root, AWS_RANGES_FILE), JSON.stringify(AWS_RANGES));
    const f = (n: string, body: string) => {
      writeFileSync(join(root, n), body);
      return join(root, n);
    };
    const argv = [
      "--shared",
      "2026-10-23",
      "--anonymity-exits",
      f("exits.txt", "198.51.100.7\n"),
      "--consumer-vpn",
      f("vpn.txt", "203.0.113.9\n"),
      "--private-relay",
      f("relay.csv", "192.0.2.0/24,GB,GB-EN,London,\n"),
    ];
    expect(main(argv, () => undefined, root)).toBe(0);
    expect(JSON.parse(readFileSync(join(root, SHARED_EGRESS_FILE), "utf8")).pinned).toBe("2026-10-23");
    expect(main([], () => undefined, root)).toBe(0);
  });
});
