import { describe, expect, it } from "vitest";
import { installDeployersOf } from "../../normalise/events.js";
import { ACCT_A, ACCT_B } from "../../render/__fixtures__/digest.js";
import {
  type FirstScanRead,
  type KnownGoodNow,
  knownGoodProposals,
  MAX_EGRESS_PROPOSALS,
  MIN_IAC_CALLS,
  type ReadCall,
  type ReadEgress,
  roleOf,
} from "./known-good-proposals.js";

const ACCOUNT = ACCT_A;
const ELSEWHERE = ACCT_B;
const SCAN = "01J0000000000000000000000A";
const DEPLOY = `arn:aws:iam::${ACCOUNT}:role/ci/github-deploy`;
const NONE: KnownGoodNow = { deployer_principals: [], org_egress_cidrs: [] };
let n = 0;
const call = (issuerArn: string | null, over: Partial<ReadCall> = {}): ReadCall => ({
  eventId: `event-${n++}`,
  issuerArn,
  account: ACCOUNT,
  scanId: SCAN,
  eventSource: "cloudformation.amazonaws.com",
  eventName: "ExecuteChangeSet",
  failed: false,
  ...over,
});
const egress = (address: string, over: Partial<ReadEgress> = {}): ReadEgress => ({
  address,
  via: "nat_gateway",
  account: ACCOUNT,
  resourceId: "nat-0123456789abcdef0",
  scanId: SCAN,
  ...over,
});
const read = (over: Partial<FirstScanRead> = {}): FirstScanRead => ({
  completedFull: true,
  scanId: SCAN,
  watched: [ACCOUNT],
  installRoles: installDeployersOf("aws", ACCOUNT, [], "1"),
  calls: [call(DEPLOY), call(DEPLOY, { eventName: "CreateChangeSet" })],
  egress: [egress("198.51.100.7")],
  ...over,
});
const roles = (out: readonly { list: string; value: string }[]) =>
  out.filter((p) => p.list === "allowlists.deployer_principals").map((p) => p.value);

describe("Known good proposals from the first full scan", () => {
  it("proposes one deployment role, by its issuer ARN with its path, and one outbound address", () => {
    const out = knownGoodProposals(read(), NONE);
    expect(out.filter((p) => p.list === "allowlists.deployer_principals")).toEqual([
      { list: "allowlists.deployer_principals", value: DEPLOY, support: 2, why: "iac_calls" },
    ]);
    expect(out.filter((p) => p.list === "network.org_egress_cidrs")).toEqual([
      { list: "network.org_egress_cidrs", value: "198.51.100.7/32", support: 1, why: "nat_gateway" },
    ]);
  });

  it("proposes nothing before a completed full scan", () => {
    expect(knownGoodProposals(read({ completedFull: false }), NONE)).toEqual([]);
  });

  it("counts one event once, however many times the scan read it", () => {
    const once = call(DEPLOY);
    expect(knownGoodProposals(read({ calls: [once, once, { ...once }] }), NONE)).toEqual(
      knownGoodProposals(read({ calls: [] }), NONE),
    );
    const twice = knownGoodProposals(read({ calls: [once, once, call(DEPLOY)] }), NONE);
    expect(twice.find((p) => p.value === DEPLOY)?.support).toBe(MIN_IAC_CALLS);
  });

  it("never proposes the install's own deploy role, whatever its case, nor Warden's own roles", () => {
    for (const own of [
      `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
      `arn:aws:iam::${ACCOUNT}:role/wardensec-deploy`,
      `arn:aws:iam::${ACCOUNT}:role/team/WARDENSEC-reader`,
    ]) {
      expect(roles(knownGoodProposals(read({ calls: [call(own), call(own)] }), NONE)), own).toEqual([]);
    }
    const org = installDeployersOf("aws", ACCOUNT, [ELSEWHERE], "1");
    const exec = `arn:aws:iam::${ELSEWHERE}:role/stacksets-exec-0123abcd`;
    const calls = [call(exec, { account: ELSEWHERE }), call(exec, { account: ELSEWHERE })];
    expect(roles(knownGoodProposals(read({ watched: [ACCOUNT, ELSEWHERE], installRoles: org, calls }), NONE))).toEqual(
      [],
    );
  });

  it("takes only this scan's reads in a watched account, and a session with no role issuer proposes nothing", () => {
    const calls = [
      call(DEPLOY, { scanId: "01J0000000000000000000000B" }),
      call(DEPLOY, { scanId: "01J0000000000000000000000B" }),
      call(DEPLOY, { account: ELSEWHERE }),
      call(DEPLOY, { account: ELSEWHERE }),
      call(null),
      call(null),
    ];
    const out = knownGoodProposals(
      read({
        calls,
        egress: [egress("198.51.100.8", { account: ELSEWHERE }), egress("198.51.100.9", { scanId: "other" })],
      }),
      NONE,
    );
    expect(out).toEqual([]);
  });

  it("never proposes what is listed, failed, too rare, private or not a role", () => {
    const listed: KnownGoodNow = { deployer_principals: [DEPLOY.toUpperCase()], org_egress_cidrs: ["198.51.100.0/24"] };
    expect(knownGoodProposals(read(), listed)).toEqual([]);
    const user = `arn:aws:iam::${ACCOUNT}:user/alice`;
    const out = knownGoodProposals(
      read({
        calls: [
          call(user),
          call(user),
          call(DEPLOY, { failed: true }),
          call(DEPLOY, { failed: true }),
          ...Array.from({ length: MIN_IAC_CALLS - 1 }, () => call(DEPLOY)),
          call(DEPLOY, { eventSource: "s3.amazonaws.com", eventName: "PutObject" }),
        ],
        egress: [egress("10.0.0.5", { via: "elastic_ip" }), egress("not-an-address", { via: "elastic_ip" })],
      }),
      NONE,
    );
    expect(out).toEqual([]);
  });

  it("counts an address once per resource and orders, deduplicates and caps the same for any input order", () => {
    const other = `arn:aws:iam::${ACCOUNT}:role/pipeline`;
    const addresses = Array.from({ length: MAX_EGRESS_PROPOSALS + 5 }, (_, i) =>
      egress(`203.0.113.${100 + i}`, { via: "elastic_ip", resourceId: `eipalloc-${i}` }),
    );
    const again = addresses.map((e) => ({ ...e }));
    const second = egress("203.0.113.100", { via: "nat_gateway", resourceId: "nat-1" });
    const calls = [call(other), call(other), call(other), call(DEPLOY), call(DEPLOY)];
    const a = knownGoodProposals(read({ calls, egress: [...addresses, ...again, second] }), NONE);
    const b = knownGoodProposals(read({ calls: [...calls].reverse(), egress: [second, ...addresses].reverse() }), NONE);
    expect(a.map((p) => p.value)).toEqual(b.map((p) => p.value));
    expect(roles(a)).toEqual([other, DEPLOY]);
    const shown = a.filter((p) => p.list === "network.org_egress_cidrs");
    expect(shown).toHaveLength(MAX_EGRESS_PROPOSALS);
    expect(shown[0]).toEqual({
      list: "network.org_egress_cidrs",
      value: "203.0.113.100/32",
      support: 2,
      why: "nat_gateway",
    });
    expect(shown[1]?.support).toBe(1);
  });

  it("takes a role ARN as CloudTrail states it and refuses anything that is not a role", () => {
    expect(roleOf(DEPLOY)).toBe(DEPLOY);
    expect(roleOf(`arn:aws:sts::${ACCOUNT}:assumed-role/github-deploy/run-42`)).toBeNull();
    expect(roleOf(`arn:aws:iam::${ACCOUNT}:user/alice`)).toBeNull();
    expect(roleOf(null)).toBeNull();
  });
});
