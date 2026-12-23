import { describe, expect, it } from "vitest";
import type { AwsPlace } from "./expected.js";
import { kindOfArn, type LivePorts, parseArn, readLive } from "./live.js";

// the live rows come from ListStackResources, the install label across a cluster and the install tag per account and
// region. A read that fails is a gap, never an empty answer.

const HUB: AwsPlace = { account: "111111111111", region: "us-east-1" };
const MEMBER: AwsPlace = { account: "222222222222", region: "eu-west-1" };

function ports(over: Partial<LivePorts> = {}): LivePorts & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    listStackResources: (stack, place) => {
      calls.push(`stack ${stack} ${place.account}`);
      return Promise.resolve(
        stack === "wardensec-defend"
          ? null
          : [
              {
                logical_id: "HubRole",
                physical_id: "Wardensec-Hub",
                type: "AWS::IAM::Role",
                status: "CREATE_COMPLETE",
              },
            ],
      );
    },
    listLabelled: (cluster, id) => {
      calls.push(`k8s ${cluster} ${id}`);
      return Promise.resolve([{ api_version: "v1", kind: "ConfigMap", namespace: "wardensec", name: "x" }]);
    },
    tagSearch: (place, id) => {
      calls.push(`tag ${place.account}/${place.region} ${id}`);
      return Promise.resolve([]);
    },
    ...over,
  };
}

const scope = {
  install_id: "q2r3s4t5",
  stacks: [
    { stack: "wardensec-hub", place: HUB },
    { stack: "wardensec-defend", place: HUB },
  ],
  clusters: ["prod"],
  places: [HUB, MEMBER],
};

describe("reading what is live", () => {
  it("reads every stack, the cluster by the install label and every place by the install tag", async () => {
    const p = ports();
    const r = await readLive(p, scope);
    expect(p.calls.sort()).toEqual([
      "k8s prod q2r3s4t5",
      "stack wardensec-defend 111111111111",
      "stack wardensec-hub 111111111111",
      "tag 111111111111/us-east-1 q2r3s4t5",
      "tag 222222222222/eu-west-1 q2r3s4t5",
    ]);
    expect(r.stacks.get("wardensec-hub")?.resources).toHaveLength(1);
    // A stack that does not exist is an answer (null), not a gap.
    expect(r.stacks.get("wardensec-defend")?.resources).toBeNull();
    expect(r.k8s.get("prod")).toHaveLength(1);
    expect(r.tagged.map((t) => t.place.account)).toEqual(["111111111111", "222222222222"]);
    expect(r.gaps).toEqual([]);
  });

  it("turns each failed read into a gap and leaves the place out, never an empty answer", async () => {
    const fail = () => Promise.reject(new Error("AccessDenied"));
    const r = await readLive(ports({ listStackResources: fail, listLabelled: fail, tagSearch: fail }), scope);
    expect(r.stacks.size).toBe(0);
    expect(r.k8s.size).toBe(0);
    expect(r.tagged).toEqual([]);
    expect(r.gaps.map((g) => g.source).sort()).toEqual(["k8s", "stack", "stack", "tag", "tag"]);
  });

  it("refuses a scope whose install id is not one", async () => {
    await expect(readLive(ports(), { ...scope, install_id: "Q2R3S4T5; rm" })).rejects.toThrow(TypeError);
  });
});

describe("ARNs from the tag search", () => {
  it("parses the fixed fields and names IAM kinds by their CloudFormation type", () => {
    const role = parseArn("arn:aws:iam::111111111111:role/path/Evil");
    expect(role).toMatchObject({ service: "iam", account: "111111111111", region: "" });
    expect(kindOfArn(role as NonNullable<typeof role>)).toBe("AWS::IAM::Role");
    const pol = parseArn("arn:aws:iam::111111111111:policy/Wardensec-Hub");
    expect(kindOfArn(pol as NonNullable<typeof pol>)).toBe("AWS::IAM::ManagedPolicy");
    const sg = parseArn("arn:aws:ec2:us-east-1:111111111111:security-group/sg-0abc");
    expect(kindOfArn(sg as NonNullable<typeof sg>)).toBe("aws:ec2/security-group");
  });

  it("refuses what is not an ARN, and never lets the resource part choose a kind", () => {
    expect(parseArn("not-an-arn")).toBeNull();
    expect(parseArn("arn:aws:iam::1234:role/x")).toBeNull();
    const odd = parseArn("arn:aws:s3:::<script>alert(1)</script>");
    expect(odd).not.toBeNull();
    expect(kindOfArn(odd as NonNullable<typeof odd>)).toBe("aws:s3");
  });
});

describe("the sweep's live read", () => {
  it("asks for no cluster when none is named, so a chart it cannot declare is never called drift", async () => {
    const p = ports();
    const read = await readLive(p, {
      install_id: "q2r3s4t5",
      stacks: [{ stack: "wardensec-hub", place: HUB }],
      clusters: [],
      places: [HUB, MEMBER],
    });
    expect(p.calls.filter((c) => c.startsWith("k8s"))).toEqual([]);
    expect(read.k8s.size).toBe(0);
    expect(read.gaps).toEqual([]);
    expect(read.tagged.map((t) => t.place.account)).toEqual(["111111111111", "222222222222"]);
  });

  it("keeps a place whose tag search failed as a gap and still reads the others", async () => {
    const p = ports({
      tagSearch: (place) =>
        place.account === MEMBER.account ? Promise.reject(new Error("denied")) : Promise.resolve([]),
    });
    const read = await readLive(p, { install_id: "q2r3s4t5", stacks: [], clusters: [], places: [HUB, MEMBER] });
    expect(read.gaps).toEqual([{ source: "tag", place: MEMBER }]);
    expect(read.tagged).toHaveLength(1);
  });
});
