import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { channelFingerprint } from "../authority/kernel/genesis.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { ACCOUNT, ENV, HeadWorld, INSTALL, POOL, REGION, startingValues } from "../gate/__fixtures__/head-world.js";
import { doorKey } from "../notary/door-address.js";
import { openingBytes } from "../notary/opening.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { keeperId } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { gateHeadAt } from "./__fixtures__/gate-head.js";
import {
  CONFIRM_PROMPT,
  type DefendBellFacts,
  type DefendBellPorts,
  defendBellFacts,
  defendBellPlan,
  deployAssumerLines,
  deployDefendStacks,
  runDefendBell,
} from "./defend-bell.js";
import { headUpgradePort } from "./gate-client.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// The historical readbacks still exercise the real Gate transport. On protected releases setup directs people
// to the staged plan, and a legacy readback alone cannot produce any deployment.

const K1 = keeperId(1);
const NONCE = "cd".repeat(16);
const ADDRESS = "keeper@example.com";
const ROLE = `arn:aws:iam::${ACCOUNT}:role/BreakGlass`;
const EDGE = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/edge-eks`;
const THEIRS = `arn:aws:eks:${REGION}:999988887777:cluster/theirs`;
const DEFEND_OUT = {
  DefendEip: "198.51.100.7",
  DefendStsVpce: "vpce-0123456789abcdef0",
  DefendS3Vpce: "vpce-00000000000000003",
  VerifierSecurityGroupId: "sg-0fedcba9876543210",
};

/** A founded install whose genesis chose Defend, with the signed zips A17 and A17b write. */
function genesisChoseDefend(o: { fenceZip?: boolean } = {}) {
  const w = new HeadWorld();
  w.stacks.set("wardensec-boundaries", {
    id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-boundaries/00000000-0000-4000-8000-000000000002`,
    status: "CREATE_COMPLETE",
    region: REGION,
    created: "2026-09-01T10:00:00Z",
    params: { InstallId: INSTALL, DefendProduct: "defend" },
    outputs: { ConfirmKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000005` },
  });
  w.stack("hub", startingValues("hub", { ProxiedRegions: "eu-west-1", ConsoleEnabled: "true" }), {
    StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
    AuthorityBucketName: ENV.AUTHORITY_BUCKET,
    CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
    SignedCodeBucketName: w.signed.name,
    CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/wardensec_abcd2345/AbCdEf1234`,
  });
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
  w.stack("gate", startingValues("gate", { GateBootstrap: "no", AuthorityBucket: ENV.AUTHORITY_BUCKET }));
  w.stack("cluster", startingValues("cluster"));
  w.outputsOnCreate.set("wardensec-defend", DEFEND_OUT);
  const fp = channelFingerprint("C-0000000c", NONCE, ADDRESS);
  const channels: Json = [
    { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
    { channel_id: "C-0000000c", role: "notice", kind: "email", fp, keeper_id: K1 },
  ];
  w.genesis({
    defend: true,
    over: {
      channels,
      defend: {
        classes: ["identity", "contain"],
        scope: { accounts: [ACCOUNT], clusters: [ENV.CLUSTER_ARN, EDGE] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: { breakglass: [{ arn: ROLE, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
      },
    },
  });
  const zipOf = (name: string) => (w.rel.m.files[name] as { sha256: string }).sha256;
  w.putBytes(
    w.signed,
    `signed/wardensec-verifier/${zipOf("wardensec-verifier.zip")}/job-0001`,
    Buffer.from("signed verifier zip"),
  );
  if (o.fenceZip !== false) {
    w.putBytes(
      w.signed,
      `signed/wardensec-fence-writer/${zipOf("wardensec-fence-writer.zip")}/job-0002`,
      Buffer.from("signed session cutoff writer zip"),
    );
  }
  const sealed = w.L.put("witness.channels", K1, { channels }, { key: w.k });
  w.putBytes(
    w.release,
    doorKey(sealed.body_sha256),
    Buffer.from(openingBytes({ v: 1, openings: [{ channel_id: "C-0000000c", nonce: NONCE, address: ADDRESS }] })),
  );
  w.syncLedger();
  return w;
}

/** Setup's two ports over the world: the gate's bell through setup's own Invoke, and DescribeStacks. */
function portsOver(w: HeadWorld): DefendBellPorts {
  const port = headUpgradePort(gateHeadAt(w).invoke);
  return {
    ring: () => port.reconcile(),
    async stack(name, region) {
      const cfn = cloudFormationClient({ region, credentials: () => CREDS, transport: w.transport });
      const page = await cfn.describeStacks(name, null).catch(() => null);
      const s = page?.items[0];
      if (s === undefined) return null;
      return {
        status: s.stackStatus,
        parameters: Object.fromEntries(s.parameters.map((p) => [p.key, p.value ?? ""])),
      };
    },
  };
}

const FACTS: DefendBellFacts = {
  hub_account: ACCOUNT,
  home_region: REGION,
  own_cluster_arn: ENV.CLUSTER_ARN,
  clusters: [ENV.CLUSTER_ARN, EDGE],
};

describe("the former A17 readbacks observe stacks without deploying from the old approval", () => {
  it("deploys nothing before A17's readback is recorded, and A17 says its stack is not there", async () => {
    const w = genesisChoseDefend();
    const r = await runDefendBell("A17", FACTS, portsOver(w));
    expect(r.ok).toBe(false);
    expect(r.lines.join("\n")).toContain("NOT YET: wardensec-defend does not exist yet.");
    expect(w.stacks.has("wardensec-defend")).toBe(false);
  });

  it("refuses to deploy from the old readback alone, even with signed archives", async () => {
    const w = genesisChoseDefend();
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    const ports = portsOver(w);
    for (const step of ["A17", "A17b", "A17c"] as const) {
      expect((await runDefendBell(step, FACTS, ports)).ok).toBe(false);
    }
    expect(w.stacks.has("wardensec-defend")).toBe(false);
    expect(w.stacks.has("wardensec-member-defend")).toBe(false);
    expect(w.stacks.has("wardensec-defend-cluster-edge-eks")).toBe(false);
    expect(w.live("cluster").DefendEnabled).toBe("no");
    expect(w.executed).toEqual([]);
    expect(w.subscriptions).toEqual([]);
  });

  it("leaves prepared networking off while the writer archive is missing", async () => {
    const w = genesisChoseDefend({ fenceZip: false });
    w.stack("defend", startingValues("defend", { DeploymentStage: "prepare" }), DEFEND_OUT);
    const result = await runDefendBell("A17b", FACTS, portsOver(w));
    expect(result.ok).toBe(false);
    expect(result.lines.join("\n")).toContain("NOT YET: wardensec-member-defend does not exist yet.");
    expect(w.live("defend").DeploymentStage).toBe("prepare");
    expect(w.stacks.has("wardensec-member-defend")).toBe(false);
    expect(w.executed).toEqual([]);
    expect(w.subscriptions).toEqual([]);
  });

  it("never reads an update CloudFormation rolled back as the step done", async () => {
    const w = genesisChoseDefend();
    w.a17Readback = a17ReadbackRecord(w.L.genesisHash as string) as string;
    const ports = portsOver(w);
    w.stack("defend", startingValues("defend"), DEFEND_OUT);
    w.stack("memberDefend", startingValues("memberDefend", { DefendEnabled: "yes" }));
    w.setStatus("wardensec-defend", "UPDATE_ROLLBACK_COMPLETE");
    w.setStatus("wardensec-member-defend", "UPDATE_ROLLBACK_COMPLETE");
    const a17 = await runDefendBell("A17", FACTS, ports);
    expect(a17.ok).toBe(false);
    expect(a17.lines.join("\n")).toContain(
      "NOT YET: wardensec-defend's last update failed and was rolled back (UPDATE_ROLLBACK_COMPLETE).",
    );
    const a17b = await runDefendBell("A17b", FACTS, ports);
    expect(a17b.ok).toBe(false);
    expect(a17b.lines.join("\n")).toContain("wardensec-member-defend's last update failed and was rolled back");
  });

  it("names a cluster of another account as the organization administrator's, and reads nothing for it", async () => {
    const w = genesisChoseDefend();
    const r = await runDefendBell(
      "A17c",
      { ...FACTS, clusters: [THEIRS] },
      { ...portsOver(w), ring: async () => ({ ok: true, seq: 1, notices: [] }) },
    );
    expect(r.lines.join("\n")).toContain(`${THEIRS} is in another account`);
  });
});

describe("what A17b and A17c ask the install service's reconcile trigger for, before it is rung", () => {
  it("names each stack the readback holds the step to, from the facts alone", () => {
    const b = defendBellPlan("A17b", FACTS);
    expect(b.lines.join("\n")).toContain(`wardensec-member-defend in ${REGION}, with DefendEnabled yes`);
    const c = defendBellPlan("A17c", { ...FACTS, clusters: [ENV.CLUSTER_ARN, EDGE, THEIRS] });
    const text = c.lines.join("\n");
    expect(text).toContain("wardensec-defend-cluster-edge-eks in us-east-1");
    expect(text).toContain("wardensec-cluster in");
    expect(text).toContain(`${THEIRS} is in another account`);
  });

  it("is another plan when the scope it reads is another scope", () => {
    const one = defendBellPlan("A17c", FACTS).changes;
    expect(defendBellPlan("A17c", { ...FACTS }).changes).toEqual(one);
    expect(defendBellPlan("A17c", { ...FACTS, clusters: [ENV.CLUSTER_ARN] }).changes).not.toEqual(one);
    expect(defendBellPlan("A17b", FACTS).changes).not.toEqual(one);
  });
});

describe("what A17 prints for the approvers to sign or run", () => {
  it("prints the deploy-assumer snapshot in the lines Settings › Defend reads", () => {
    const lines = deployAssumerLines([
      { arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, unique_id: "AROAAAAAAAAAAAAAAAA1" },
      { arn: `arn:aws:iam::${ACCOUNT}:role/ci`, unique_id: "AROABBBBBBBBBBBBBBB2" },
    ]);
    expect(lines).toContain(`  arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy AROAAAAAAAAAAAAAAAA1`);
    expect(lines.join("\n")).toContain("Defend protects none of them until an approver signs this list");
    expect(deployAssumerLines({ unread: "IAM refused" }).join("\n")).toContain("could not be read: IAM refused");
  });

  it("tells each approver to confirm with the command, never the mailed link", () => {
    expect(CONFIRM_PROMPT.join("\n")).toContain("warden alerts confirm");
    expect(CONFIRM_PROMPT.join("\n")).toContain("Unsubscribe protection is not verified.");
    // two AWS mails for the first approver, the confirm topic's and the pager's, each confirmed the same way.
    expect(CONFIRM_PROMPT.join("\n")).toContain("second AWS mail, for the pager topic");
    expect(CONFIRM_PROMPT.join("\n")).toContain("Do not follow either link.");
    expect(CONFIRM_PROMPT.join("\n")).toContain("Paste the links");
  });

  it("has no facts while Defend is not in effect", () => {
    expect(defendBellFacts({ defend: undefined, genesis: null } as never)).toHaveProperty("why");
  });

  it("names the cluster in the effective scope when reading back ECS", () => {
    const arn = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/watched`;
    const on = { defend: { on: { scope: { clusters: [arn] } } }, genesis: { hub: null } } as never;
    const installed = { hub_account: ACCOUNT, home_region: "us-east-1", own_cluster_arn: null };
    expect(defendBellFacts(on, installed, "ecs")).toEqual({
      why: `Defend's signed scope names ${arn}, but this install runs on ECS and has no cluster.`,
    });
  });

  it("takes the install's own hub facts when genesis carries none, and genesis's when it does", () => {
    const own = `arn:aws:eks:us-east-1:${ACCOUNT}:cluster/demo-eks`;
    const installed = { hub_account: ACCOUNT, home_region: "us-east-1", own_cluster_arn: own };
    const on = { defend: { on: { scope: { clusters: [own] } } }, genesis: { hub: null } } as never;
    expect(defendBellFacts(on, installed)).toEqual({ ...installed, clusters: [own] });
    expect(defendBellFacts(on)).toHaveProperty("why");
    const signed = `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/signed`;
    const hub = { account_id: ACCOUNT, home_region: "eu-west-1", cluster_arn: signed, install_id: "abcd2345" };
    const both = { defend: { on: { scope: { clusters: [] } } }, genesis: { hub } } as never;
    expect(defendBellFacts(both, installed)).toMatchObject({ home_region: "eu-west-1", own_cluster_arn: signed });
  });
});

it("waits for both Defend stacks across multiple reconciles in one session", async () => {
  let rings = 0;
  let elapsed = 0;
  const ring = vi.fn(async () => ({ ok: true as const, seq: ++rings, notices: [] }));
  const result = await deployDefendStacks(FACTS, {
    ring,
    stack: (name) => {
      if (name === "wardensec-hub") {
        return Promise.resolve({ status: "UPDATE_COMPLETE", parameters: { DefendEnabled: rings >= 2 ? "yes" : "no" } });
      }
      if (name === "wardensec-defend") {
        return Promise.resolve(
          rings === 0 ? null : { status: elapsed <= 20_000 ? "CREATE_IN_PROGRESS" : "CREATE_COMPLETE", parameters: {} },
        );
      }
      return Promise.resolve(rings < 3 ? null : { status: "CREATE_COMPLETE", parameters: { DefendEnabled: "yes" } });
    },
    clock: {
      now: () => elapsed,
      sleep: (ms) => {
        elapsed += ms;
        return Promise.resolve();
      },
    },
  });
  expect(result).toEqual({ ok: true });
  expect(ring).toHaveBeenCalledTimes(3);
  expect(elapsed).toBe(125_000);
});

it("names the failed cluster and preserves Watch without promising removal for a legacy cluster stack", async () => {
  const ring = vi.fn(async () => ({ ok: true as const, seq: 1, notices: [] }));
  const result = await runDefendBell(
    "A17c",
    { ...FACTS, clusters: [EDGE] },
    {
      ring,
      stack: (name) =>
        Promise.resolve(
          name === "wardensec-defend-cluster-edge-eks"
            ? { status: "ROLLBACK_COMPLETE", parameters: {}, failure: "AWS refused the resource" }
            : null,
        ),
    },
  );
  expect(result.lines.join(" ")).toContain(
    "wardensec-defend-cluster-edge-eks in us-east-1 failed to deploy: AWS refused the resource. Watch keeps running.",
  );
  expect(result.lines.join(" ")).not.toContain("warden uninstall");
  expect(ring).not.toHaveBeenCalled();
});

// The organization guard lets only the install service's own roles delete a Warden stack, so a recovery that names a
// delete-stack would be refused exactly where it matters.
const GUARD = readFileSync(join(import.meta.dirname, "../../infra/cloudformation/wardensec-org.yaml"), "utf8")
  .split("\n")
  .find((line) => line.includes('"Sid":"OnlyGateDrivesStacks"'));

it.each(["wardensec-defend", "wardensec-member-defend"])(
  "stops at once when %s's first create failed, names it, and offers no delete the guard refuses",
  async (failing) => {
    expect(GUARD).toContain('"cloudformation:DeleteStack"');
    expect(GUARD).toContain(failing === "wardensec-defend" ? "stack/wardensec-defend*" : "stack/wardensec-member*");
    const exceptions = GUARD?.match(/"ArnNotLike":\{"aws:PrincipalArn":\[([^\]]*)\]/)?.[1];
    expect(exceptions).toContain("role/Wardensec-Applier");
    expect(exceptions).toContain("role/Wardensec-Gate-Retire");
    expect(exceptions).not.toContain('role/Wardensec-Gate"');
    const ring = vi.fn(async () => ({ ok: true as const, seq: 1, notices: [] }));
    const sleep = vi.fn(() => Promise.resolve());
    const result = await deployDefendStacks(FACTS, {
      ring,
      stack: (name): Promise<{ status: string; parameters: Record<string, string> }> =>
        Promise.resolve(
          name === failing
            ? {
                status: "ROLLBACK_COMPLETE",
                parameters: {} as Record<string, string>,
                failure: "AWS refused the resource.",
              }
            : name === "wardensec-hub"
              ? { status: "UPDATE_COMPLETE", parameters: { DefendEnabled: "yes" } }
              : { status: "CREATE_COMPLETE", parameters: { DefendEnabled: "yes" } },
        ),
      clock: { now: () => 0, sleep },
    });
    expect(result.ok).toBe(false);
    const why = result.ok ? "" : result.why;
    expect(why).toContain(`${failing} failed to deploy: AWS refused the resource. Watch keeps running.`);
    expect(why).toContain("To get Defend, run `warden uninstall` and install Warden again.");
    expect(why).not.toMatch(/delete-stack|aws cloudformation/);
    expect(ring).not.toHaveBeenCalled();
    expect(sleep).not.toHaveBeenCalled();
  },
);

it("reports the deployment refusal before sleeping", async () => {
  const sleep = vi.fn(() => Promise.resolve());
  const result = await deployDefendStacks(FACTS, {
    ring: async () => ({
      ok: true,
      seq: 1,
      notices: [
        {
          code: "GATE_PARAM_NOT_READ",
          detail:
            "defend deployment: more than 4 control-plane subnets (found 6) (install service at 2026-01-01T00:00:00.000Z)",
        },
      ],
    }),
    stack: async () => null,
    clock: { now: () => 0, sleep },
  });
  expect(result).toMatchObject({
    ok: false,
    why: expect.stringMatching(/GATE_PARAM_NOT_READ: .*found 6.*AWS administrator/),
  });
  expect(sleep).not.toHaveBeenCalled();
});

it("returns a permanent planning refusal in both terminal paths without polling", async () => {
  const ring = vi.fn(async () => ({
    ok: false as const,
    refusals: [{ code: "GATE_TEMPLATE_FOREIGN" as const, detail: "The release template could not be verified" }],
  }));
  const sleep = vi.fn(async () => undefined);
  const ports = { ring, stack: async () => null, clock: { now: () => 0, sleep } };
  const result = await deployDefendStacks(FACTS, ports);
  expect(result).toMatchObject({ ok: false, why: expect.stringContaining("GATE_TEMPLATE_FOREIGN") });
  const bell = await runDefendBell("A17", FACTS, ports);
  expect(bell.ok).toBe(false);
  expect(bell.lines.join(" ")).toContain("The release template could not be verified");
  expect(bell.lines.join(" ")).toContain("Watch can continue");
  expect(ring).toHaveBeenCalledTimes(2);
  expect(sleep).not.toHaveBeenCalled();
});
