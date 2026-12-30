import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import * as dns from "../launch/dns.js";
import { jsonAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { delegationDns } from "./__fixtures__/delegation-dns.js";
import { SdkError } from "./__fixtures__/sdk.js";
import { goAccount } from "./bootstrap/__fixtures__/go-account.js";
import { parseArgs, uninstallOptions } from "./dispatch-surface.js";
import * as signing from "./first-signature.js";
import * as drafting from "./founding-draft.js";
import * as pairing from "./pairing-aws.js";
import { baselineSha256, SharedSettingsBaseline } from "./shared-baseline.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

it.each([true, false])(
  "binds the digest before A02 and finishes with approved shared reads available %s",
  async (available) => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const run = "1a".repeat(12);
      const expires = new Date(h.now() + 3600000).toISOString();
      const result = await h.run({
        approve: true,
        paired: true,
        view: "compact",
        tty: true,
        columns: 80,
        runId: run + ":plan",
        expires,
      });
      expect(result.code, result.errors).toBe(74);
      const file = readdirSync(h.root).find((n) => n.endsWith(".baseline"));
      expect(file, result.text.slice(0, 500)).toBeDefined();
      if (!file) throw new Error("No observation");
      const baseline = SharedSettingsBaseline.parse(JSON.parse(readFileSync(join(h.root, file), "utf8")));
      expect(baseline.settings.map((s) => s.kind)).toEqual(expect.arrayContaining(["log-policy", "delegation"]));
      expect(result.text).toContain(baselineSha256(baseline));
      expect(h.estate.stacks.size).toBe(0);
      const sha = readFileSync(join(h.root, "go-" + run + ".sha"), "utf8").split(" ")[0];
      if (!sha) throw new Error("No approval");
      const opts = { paired: true, runId: run + ":0", sha, expires } as const;
      const started = await h.run(opts);
      expect(started.code, started.errors).toBe(75);
      const finished = await h.run({
        ...opts,
        installer: true,
        approvedBootstrap: true,
        ...(available ? {} : { omitSharedReads: true as const }),
      });
      expect(finished.code, finished.errors).toBe(0);
      if (!available) {
        expect(finished.errors).toContain("approved administrator session");
        expect(finished.text).not.toContain("Shared settings SHA-256 ");
        return;
      }
      expect(finished.text).toContain("Shared settings SHA-256 " + baselineSha256(baseline) + " applied ");
      expect(JSON.parse(readFileSync(join(h.root, "shared-" + baseline.installId + ".json"), "utf8")).baseline).toEqual(
        baseline,
      );
    } finally {
      h.restore();
    }
  },
);

it.each([
  ["refuses the registration", "refused", 1],
  ["expires without a registration", "expired", 0],
] as const)("names the setup words as the way to finish when terminal pairing %s", async (_, outcome, code) => {
  const pair = signing.pairFirstSignature;
  const paired = vi
    .spyOn(signing, "pairFirstSignature")
    .mockImplementation((at, setupCode, port) =>
      outcome === "expired" ? pair(at, setupCode, { ...port, now: () => at.deadline }) : Promise.resolve(outcome),
    );
  const drafted = vi
    .spyOn(drafting, "issueFoundingDraft")
    .mockImplementation(vi.fn().mockResolvedValue({ challenge: "fixture" }));
  const mailbox = vi
    .spyOn(pairing, "setupPairingMailbox")
    .mockReturnValue({ offer: vi.fn(), candidate: vi.fn(), publishDraft: vi.fn() });
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    const run = "3c".repeat(12);
    const expires = new Date(h.now() + 3600000).toISOString();
    const planned = await h.run({
      approve: true,
      paired: true,
      view: "compact",
      tty: true,
      runId: `${run}:plan`,
      expires,
    });
    expect(planned.code, planned.errors).toBe(74);
    const sha = readFileSync(join(h.root, `go-${run}.sha`), "utf8").split(" ")[0];
    if (!sha) throw new Error("No approval");
    const opts = { paired: true, runId: `${run}:0`, sha, expires } as const;
    expect((await h.run(opts)).code).toBe(75);
    const finished = await h.run({ ...opts, installer: true, approvedBootstrap: true });
    expect(paired).toHaveBeenCalledOnce();
    expect(finished.code, finished.errors).toBe(code);
    const fallback = "Choose Use setup words if shown, then paste your saved setup words.\n";
    if (outcome === "refused")
      expect(finished.errors).toContain(
        `The registration did not match the terms issued by this terminal. Nothing was approved.\n${fallback}`,
      );
    else expect(finished.text).toContain(`Pairing ended. ${fallback}`);
    // The file those words are in is still there to paste from.
    expect(readdirSync(h.root).filter((n) => /^setup-words-[0-9a-f]+\.txt$/.test(n))).toHaveLength(1);
  } finally {
    h.restore();
    paired.mockRestore();
    drafted.mockRestore();
    mailbox.mockRestore();
  }
});

async function planRun(h: ReturnType<typeof goAccount>) {
  const expires = new Date(h.now() + 3600000).toISOString();
  const runId = "2b".repeat(12) + ":plan";
  const result = await h.run({ approve: true, paired: true, view: "compact", tty: true, columns: 80, runId, expires });
  return { ...result, expires };
}

// The cluster administrator's access objects exist before an EKS plan can bind them.
async function prepareAccess(h: ReturnType<typeof goAccount>) {
  const command = (text: string, pattern: RegExp) => pattern.exec(text.replace(/\\\n */g, ""))?.[1] ?? "";
  const prepared = await h.run({ eksAccess: true });
  expect(prepared.code, prepared.errors).toBe(0);
  const sha = command(prepared.text, /setup eks-access --plan-sha ([a-f0-9]{64})/);
  expect((await h.run({ eksAccess: true, sha })).code).toBe(0);
  expect((await h.run({ eksAccess: true, sha })).code).toBe(0);
  const waiting = await h.run({ tty: true });
  const printed = command(
    waiting.text + waiting.errors,
    /Cluster administrator runs before approval:\s+(warden --root-sha256=[0-9a-f]{64} setup eks-access [^\n]+)/,
  );
  const seeded = await h.run({ eksAccess: true, parameters: printed.trim().split(/\s+/).slice(4) });
  expect(seeded.code, seeded.errors).toBe(0);
}

const writes = (h: ReturnType<typeof goAccount>) =>
  [...h.estate.aws.calls, ...h.admin.calls].filter(({ action }) =>
    /^(Create|Execute|Put|Update|Delete|Assume)/.test(action),
  );

function expectNothingSubmitted(h: ReturnType<typeof goAccount>, before: number) {
  expect(readdirSync(h.root).filter((n) => n.endsWith(".baseline") || /^go-.*\.sha$/.test(n))).toEqual([]);
  expect(writes(h).slice(before)).toEqual([]);
}

it.each(["ecs", "eks"] as const)(
  "names the parent's name servers and port 53 when %s setup cannot reach them",
  async (hosting) => {
    const { env } = delegationDns("timeout");
    const spy = vi.spyOn(dns, "systemDnsEnv").mockReturnValue(env);
    const h = goAccount(false, false, undefined, hosting, [], {
      dns: "elsewhere",
      protected: true,
      wholeWalk: true,
      ...(hosting === "eks" ? { admittedEks: true, peerEdge: true } : {}),
    });
    try {
      if (hosting === "eks") await prepareAccess(h);
      const before = writes(h).length;
      const result = await planRun(h);
      expect(result.code, result.errors).toBe(65);
      expect(result.errors).toContain("port 53");
      expect(result.errors).toContain("example.com");
      expect(result.errors).toContain("ns-1.awsdns-01.org (192.0.2.53)");
      expect(result.errors).not.toContain("Check read access");
      expectNothingSubmitted(h, before);
    } finally {
      h.restore();
      spy.mockRestore();
    }
  },
);

it("names the delegation target and the denied Route 53 read", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    h.wrapRead("route53:ListResourceRecordSets", (read) => (input, region) => {
      if (new Error().stack?.includes("observeShared")) throw new SdkError("AccessDenied", 403);
      return read?.(input, region);
    });
    const result = await planRun(h);
    expect(result.code, result.errors).toBe(65);
    expect(result.errors).toContain("delegation:ZFIXTURE123/wardensec.example.com");
    expect(result.errors).toContain("route53:ListResourceRecordSets (HTTP 403, AccessDenied) was denied");
    expect(result.errors).not.toContain("port 53");
    expectNothingSubmitted(h, 0);
  } finally {
    h.restore();
  }
});

it("names the failed read when the installed shared settings cannot be verified", { timeout: 60_000 }, async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    const plan = await planRun(h);
    expect(plan.code, plan.errors).toBe(74);
    const sha = readFileSync(join(h.root, `go-${"2b".repeat(12)}.sha`), "utf8").split(" ")[0] ?? "";
    const opts = { paired: true, runId: `${"2b".repeat(12)}:0`, sha, expires: plan.expires } as const;
    expect((await h.run(opts)).code).toBe(75);
    h.wrapRead("route53:ListResourceRecordSets", (read) => (input, region) => {
      if (new Error().stack?.includes("observeShared")) throw new SdkError("ThrottlingException", 400);
      return read?.(input, region);
    });
    const finished = await h.run({ ...opts, installer: true, approvedBootstrap: true });
    expect(finished.code, finished.errors).toBe(1);
    expect(finished.errors).toContain(
      "Setup could not read delegation:ZFIXTURE123/wardensec.example.com after installation.",
    );
    expect(finished.errors).toContain("AWS throttled route53:ListResourceRecordSets");
    expect(finished.errors).toContain("Keep the approved plan and run setup again before the first signature.");
    expect(finished.errors).not.toMatch(/read access/i);
  } finally {
    h.restore();
  }
});

it("passes an explicit restoration opt-out only to signed removal", () => {
  const parsed = parseArgs(["setup", "uninstall", "--skip-restoration"]);
  if ("error" in parsed) throw new Error(parsed.error);
  expect(uninstallOptions(parsed, null, {})).toMatchObject({ skipRestoration: true });
  expect(parseArgs(["setup", "uninstall", "--preview", "--skip-restoration"])).toHaveProperty("error");
  expect(parseArgs(["setup", "footprint", "--skip-restoration"])).toHaveProperty("error");
  expect(uninstallOptions({ ...parsed, stopped: true }, null, {})).not.toHaveProperty("skipRestoration");
});

it("keeps the approved ECS shared baseline on a fresh plan after A02", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    const first = await planRun(h);
    expect(first.code, first.errors).toBe(74);
    const sha = readFileSync(join(h.root, `go-${"2b".repeat(12)}.sha`), "utf8").split(" ")[0] ?? "";
    const saved = readFileSync(join(h.root, `go-${sha}.baseline`), "utf8");
    const digest = baselineSha256(SharedSettingsBaseline.parse(JSON.parse(saved)));
    const start = await h.run({ paired: true, runId: "2b".repeat(12) + ":0", sha, expires: first.expires });
    expect(start.code, start.errors).toBe(75);
    expect(h.estate.stacks.has("wardensec-base")).toBe(true);
    const fresh = await h.run({
      paired: true,
      tty: true,
      approve: true,
      runId: "3c".repeat(12) + ":plan",
      expires: first.expires,
    });
    expect(fresh.code, fresh.errors).toBe(0);
    expect(fresh.text.includes(digest), fresh.text.slice(-500)).toBe(true);
    const next = readdirSync(h.root).find((n) => n.endsWith(".baseline") && !n.includes(sha));
    expect(readFileSync(join(h.root, next ?? "missing"), "utf8")).toBe(saved);
  } finally {
    h.restore();
  }
});

it.each(["ecs", "eks"] as const)("plans before redeeming a deployment with saved %s answers", async (hosting) => {
  const h = goAccount(false, false, undefined, hosting, [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    ...(hosting === "eks" ? { admittedEks: true, peerEdge: true } : {}),
  });
  try {
    const local = ["--launcher-local-only"];
    for (const tty of [true, false]) {
      const check = (args: string[]) => h.run({ plain: true, tty, parameters: [...local, ...args] });
      expect((await check([])).code).toBe(hosting === "ecs" ? 78 : 76);
      expect((await check(["--license", "/missing"])).code).toBe(73);
      expect((await check(["--launcher-placement-only"])).code).toBe(73);
    }
    expectNothingSubmitted(h, 0);
  } finally {
    h.restore();
  }
});

it.each([
  ["ecs", 56],
  ["ecs", 57],
  ["eks", 56],
  ["eks", 57],
] as const)("checks the interactive %s zone of length %d before asking for email", async (hosting, length) => {
  const h = goAccount(false, false, undefined, hosting, [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    ...(hosting === "eks" ? { admittedEks: true, peerEdge: true } : {}),
  });
  try {
    h.wrapRead("eks:ListClusters", () => () => ({ clusters: ["demo-cluster"] }));
    const result = await h.run({
      tty: true,
      firstRun: [`${"x".repeat(length - 12)}.example.com`],
      runId: `${"ab".repeat(12)}:plan`,
    });
    expect(result.code, result.errors).toBe(65);
    expect(result.asked.includes("Your email: ")).toBe(length === 56);
    expect(result.errors).toContain(length === 56 ? "valid email" : "AWS ACM");
    expect(readdirSync(h.root)).not.toContain("answers.json");
    expectNothingSubmitted(h, 0);
  } finally {
    h.restore();
  }
});

it("uses the EKS licence plan baseline for the printed setup go approval", async () => {
  const h = goAccount(false, false, undefined, "eks", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    admittedEks: true,
    peerEdge: true,
  });
  try {
    h.wrapRead("ec2:DescribeSecurityGroups", (read) => (input, region) => {
      const id = "sg-0123456789abcdef0";
      return Array.isArray(input.GroupIds) && input.GroupIds.includes(id)
        ? { SecurityGroups: [{ GroupId: id, IpPermissions: [], IpPermissionsEgress: [{ IpProtocol: "-1" }] }] }
        : read?.(input, region);
    });
    h.wrapRead("ec2:DescribeVpcEndpoints", (read) => (input, region) => {
      const ids = input.VpcEndpointIds;
      return Array.isArray(ids) && ids.length === 1
        ? { VpcEndpoints: [{ VpcEndpointId: ids[0], PrivateDnsEnabled: true }] }
        : read?.(input, region);
    });
    const accessCleanup = {
      awsTransport: ({ path }: { path: string }) =>
        Promise.resolve(jsonAnswer(path.includes("/access-entries") ? { accessEntries: [] } : { metricFilters: [] })),
    };
    await prepareAccess(h);
    const path = join(h.root, "customer.license");
    writeFileSync(path, defendTestLicense("111122223333", Date.UTC(2026, 9, 1)), { mode: 0o600 });
    const expires = new Date(h.now() + 3600000).toISOString();
    const plan = await h.run({
      plain: true,
      paired: true,
      runId: `${"ab".repeat(12)}:plan`,
      parameters: ["--license", path],
      expires,
      accessCleanup,
    });
    expect(plan.code, plan.errors).toBe(0);
    expect([...h.accessObjects.keys()].filter((k) => k.includes("//wardensec-defend"))).toEqual([]);
    const printed = /setup go --to (\S+) --plan-sha ([a-f0-9]{64})/.exec(plan.text.replace(/\\\n */g, ""));
    const sha = printed?.[2];
    expect(readdirSync(h.root)).toContain(`go-${sha}.baseline`);
    const id = "cd".repeat(12);
    const approval = await h.run({
      paired: true,
      runId: `${id}:plan`,
      view: "compact",
      parameters: ["--to", printed?.[1] ?? ""],
      sha,
      expires,
      accessCleanup,
    });
    expect(approval.code, approval.errors).toBe(74);
    expect(readFileSync(join(h.root, `go-${id}.sha`), "utf8").split(" ")[0]).toBe(sha);
  } finally {
    h.restore();
  }
});

it("offers only the additional Defend objects after the EKS foundation enables Defend", async () => {
  const h = goAccount(false, false, undefined, "eks", [], {
    dns: "route53-here",
    protected: true,
    wholeWalk: true,
    admittedEks: true,
    peerEdge: true,
  });
  try {
    await prepareAccess(h);
    const original = [...h.accessObjects.keys()];
    const install = readFileSync(join(h.root, "install-id"), "utf8").trim();
    const account = "111122223333";
    let product = "watch";
    h.wrapRead("cloudformation:DescribeStacks", (read) => (input, region) => {
      const name = String(input.StackName);
      const params: Record<string, Record<string, string>> = {
        "wardensec-base": {},
        "wardensec-boundaries": { DefendProduct: product, Hosting: "eks" },
        "wardensec-hub": { ReleaseSha256: h.release.dir.release.verified.release_sha256 },
        "wardensec-cluster": { ClusterName: "demo-cluster", NodeGroupName: "wardensec" },
      };
      if (!Object.hasOwn(params, name)) return read?.(input, region);
      return {
        Stacks: [
          {
            StackId: `arn:aws:cloudformation:eu-central-1:${account}:stack/${name}/00000000-0000-4000-8000-000000000001`,
            StackName: name,
            StackStatus: "CREATE_COMPLETE",
            CreationTime: new Date(0),
            Parameters: Object.entries({ InstallId: install, ...params[name] }).map(
              ([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue }),
            ),
            Outputs:
              name === "wardensec-base"
                ? [
                    { OutputKey: "InstallId", OutputValue: install },
                    { OutputKey: "ReleaseBucketName", OutputValue: `wardensec-release-${account}-${install}` },
                  ]
                : [],
          },
        ],
      };
    });
    const access = (sha?: string) => h.run({ eksAccess: true, ...(sha ? { sha } : {}) });
    product = "unknown";
    expect((await access()).code).toBe(65);
    product = "defend";
    const offer = await access();
    expect(offer.code, offer.errors).toBe(0);
    const digest = /setup eks-access --plan-sha ([a-f0-9]{64})/.exec(offer.text)?.[1];
    if (!digest) throw new Error(offer.text);
    expect([...h.accessObjects.keys()]).toEqual(original);
    product = "watch";
    expect((await access(digest)).code).not.toBe(0);
    expect([...h.accessObjects.keys()]).toEqual(original);
    product = "defend";
    const result = await access(digest);
    expect(result.code, result.errors).toBe(0);
    expect([...h.accessObjects.keys()].slice(original.length)).toEqual([
      "ValidatingAdmissionPolicy//wardensec-defend-guard",
      "ValidatingAdmissionPolicyBinding//wardensec-defend-guard",
      "ClusterRole//wardensec-defend",
      "ClusterRoleBinding//wardensec-defend",
    ]);
  } finally {
    h.restore();
  }
});

it("keeps normalized interactive answers through a Route 53 lookup failure", async () => {
  const h = goAccount(false);
  try {
    let failed = false;
    h.wrapRead("route53:ListHostedZones", (read) => (...args) => {
      if (!failed) {
        failed = true;
        throw new Error("unavailable");
      }
      return read?.(...args);
    });
    const result = await h.run({
      tty: true,
      firstRun: ["invalid", " WardenSec.Example.COM ", "bad", " You@EXAMPLE.com ", "route53-here"],
    });
    expect(result.asked.join(" ")).toContain("Where is DNS hosted?");
    expect(result.errors).not.toContain("--expert");
    expect(JSON.parse(h.answers())).toMatchObject({
      zone: "wardensec.example.com",
      firstOperatorEmail: "you@example.com",
      whereDnsLives: "route53-here",
    });
    expectNothingSubmitted(h, 0);
  } finally {
    h.restore();
  }
});
