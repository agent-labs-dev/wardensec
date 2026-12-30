import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { outsideCommands, pinned } from "../../tools/pinned.js";
import { JOURNAL_HOST_VAR, SETUP_JOURNAL_DIR } from "../cli/mode.js";
import { releaseCommand } from "../release/command.js";
import { parseReleaseText } from "../release/text.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { clientShaped } from "./__fixtures__/client-shaped.js";
import { confirmedSetupRoute, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith, withEksHosting } from "./__fixtures__/verified.js";
import { ALPHA2_NO_UPGRADE, ALPHA2_RELEASE, ALPHA2_RELEASE_SHA256 } from "./alpha2.js";
import { catalogueSha256 } from "./catalogue.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";
import { drawSetupCode } from "./genesis.js";

// The walk, end to end, through the real dispatcher: one act catalogue written where the CLI looks for it, and one
// AWS door that answers the way AWS answers for an account with nothing in it. Everything here is what a first run
// actually meets — no stack, no release, no rows that can be read — and the point is that it reads well anyway.

const ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin/you@example.com";
const ACCOUNT = "123456789012";
const EKS = ["--hosting", "eks"];
const eksReleaseDir = () => ({
  release: withEksHosting({ verified: verifiedWith({}), read: () => null }),
  bytes: { text: new Uint8Array(), json: new Uint8Array(), sigs: [], roots: [], indexes: [] },
});

const ANSWERS = {
  v: 1,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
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
};

function loaderFor(credential: Record<string, unknown>) {
  return (pkg: string): Promise<unknown> => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve(credential) });
    }
    if (pkg === "@aws-sdk/client-sts") {
      return Promise.resolve({
        STSClient: class {
          send() {
            return Promise.resolve({ Arn: ARN, Account: ACCOUNT });
          }
        },
        GetCallerIdentityCommand: class {
          constructor(readonly input: unknown) {}
        },
      });
    }
    if (pkg === "@aws-sdk/client-cloudformation") {
      // What CloudFormation says about a stack that is not there. Nothing else is shimmed: an act that tried to
      // create anything in this suite would fail on a command class that does not exist.
      return Promise.resolve({
        CloudFormationClient: class {
          send(command: { input: { StackName: string } }) {
            return Promise.reject(
              Object.assign(new Error(`Stack with id ${command.input.StackName} does not exist`), {
                name: "ValidationError",
                $metadata: { httpStatusCode: 400 },
              }),
            );
          }
        },
        DescribeStacksCommand: class {
          constructor(readonly input: unknown) {}
        },
      });
    }
    return Promise.reject(new Error(`setup mode asked for ${pkg}`));
  };
}

function disclosure(over: Record<string, unknown> = {}) {
  return {
    creates: [],
    modifies: [],
    retains: [],
    changes: [],
    cost: [],
    irreversible: [],
    onFailure: ["nothing is left behind"],
    willNot: ["delete anything"],
    actions: [],
    typicalMs: 60_000,
    ...over,
  };
}

function catalogueBody() {
  return {
    v: 1 as const,
    release: "v0.4.1",
    acts: [
      {
        id: "A01",
        title: "Your address",
        kind: "stack",
        purpose: "the zone Warden names live in",
        stack: {
          nameKey: "address",
          templateFile: "wardensec-address.yaml",
          templateSha256: "a".repeat(64),
          region: "session",
          capabilities: [],
          parameters: [{ name: "ZoneName", from: "zone" }],
        },
        needs: [],
        because: [],
        optional: false,
        verifiedBy: "R1",
        disclosure: disclosure({
          creates: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", name: "", sentence: "the zone" }],
          changes: [{ logicalId: "Zone", type: "AWS::Route53::HostedZone", action: "Add" }],
          actions: [["cloudformation", "CreateChangeSet"]],
        }),
      },
      {
        id: "A02",
        title: "Delegate your domain",
        kind: "handoff",
        purpose: "four NS records at your registrar",
        who: "whoever administers DNS for the parent domain",
        needs: ["A01"],
        because: ["the four name servers do not exist until the zone does"],
        optional: true,
        verifiedBy: "R3",
        disclosure: disclosure(),
      },
    ],
  };
}

function harness(over: Partial<SetupDeps> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-09-12T11:11:00.000Z"),
    loader: loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") }),
    ...over,
  };
  return { deps, text: () => out.join(""), errors: () => err.join("") };
}

function walkHarness(over: Partial<SetupDeps> = {}) {
  const dir = makeTempDir("warden-walk-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const body = catalogueBody();
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
  const h = harness(over);
  return { ...h, dir, acts, args: (...rest: string[]) => ["setup", ...rest, "--journal", dir, "--steps", acts] };
}

// alpha.3 does not upgrade alpha.2 in place. The walk stops on an alpha.2 hub with one sentence; on a founded install of
// an earlier build of this release it points at `warden upgrade`, which moves the installation service with it.
function foundedWalk(hub: Record<string, string>, unread?: string) {
  const bytes = Buffer.from("candidate file");
  const base = verifiedWith(
    { "authority-kernel.js": { bytes }, "wardensec-gate.zip": { bytes } },
    {
      release: "v0.1.0-alpha.3",
    },
  );
  const installed = "abcd2345";
  const releaseBucket = `wardensec-release-${ACCOUNT}-${installed}`;
  const authorityBucket = `wardensec-authority-${ACCOUNT}-${installed}-g01`;
  const stockReads = vi.fn((input: { Bucket: string; Key: string }) => {
    expect(input).toMatchObject({ Bucket: authorityBucket, Key: "r/000000000000.json" });
    return Promise.resolve({ Body: new Uint8Array([1]) });
  });
  const describe = vi.fn((name: string) => {
    if (name === unread) throw Object.assign(new Error("Rate exceeded"), { name: "Throttling" });
    const params =
      name === "wardensec-gate"
        ? { InstallId: installed, GateZipKey: "stock", GateZipSha256: "9".repeat(64) }
        : { InstallId: installed, ...hub };
    return {
      Stacks: [
        {
          StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/${name}/fixture`,
          StackName: name,
          StackStatus: "UPDATE_COMPLETE",
          CreationTime: new Date(0),
          Parameters: Object.entries(params).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
          Outputs: [
            { OutputKey: "InstallId", OutputValue: installed },
            { OutputKey: "ReleaseBucketName", OutputValue: releaseBucket },
          ],
        },
      ],
    };
  });
  const load = loaderFor({});
  const t = walkHarness({
    releaseDir: () => ({
      release: { verified: base, read: () => null },
      bytes: { text: new Uint8Array(), json: new Uint8Array(), roots: [], indexes: [], sigs: [] },
    }),
    loader: (pkg) => {
      if (pkg === "@aws-sdk/client-cloudformation")
        return Promise.resolve({
          DescribeStacksCommand: class {
            constructor(readonly input: { StackName: string }) {}
          },
          CloudFormationClient: class {
            send(cmd: { input: { StackName: string } }) {
              return Promise.resolve(describe(cmd.input.StackName));
            }
          },
        });
      if (pkg === "@aws-sdk/client-s3")
        return Promise.resolve({
          GetObjectCommand: class {
            constructor(readonly input: { Bucket: string; Key: string }) {}
          },
          HeadObjectCommand: class {
            constructor(readonly input: { Bucket: string; Key: string }) {}
          },
          ListObjectVersionsCommand: class {
            constructor(readonly input: { Bucket: string; Prefix: string }) {}
          },
          S3Client: class {
            send(cmd: { constructor: { name: string }; input: { Bucket: string; Key: string } }) {
              if (cmd.constructor.name === "ListObjectVersionsCommand") {
                expect(cmd.input.Bucket).toBe(`wardensec-authority-${ACCOUNT}-${installed}-g01`);
                return Promise.resolve({ Versions: [{ Key: "r/000000000000.json" }], IsTruncated: false });
              }
              // Nothing of alpha.2 is stocked in this release bucket.
              if (cmd.constructor.name === "HeadObjectCommand")
                return Promise.reject(Object.assign(new Error("missing"), { name: "NotFound" }));
              return stockReads(cmd.input);
            }
          },
        });
      return load(pkg);
    },
  });
  return { t, stockReads };
}

it("stops the ordinary setup walk and A03 preview on an alpha.2 install with one sentence", async () => {
  const { t, stockReads } = foundedWalk({ Release: ALPHA2_RELEASE, ReleaseSha256: ALPHA2_RELEASE_SHA256 });
  expect(await setupDispatch(t.args("plan"), t.deps)).toBe(1);
  expect(await setupDispatch(t.args("show", "--step", "A03"), t.deps)).toBe(1);
  expect(t.errors()).toContain(ALPHA2_NO_UPGRADE);
  expect(t.errors()).not.toContain("GATE_ZIP_AUTHORITY_UNREADY");
  expect(t.text()).not.toMatch(/approve A03|until approvers|Releases/);
  expect(stockReads).not.toHaveBeenCalled();
});

it("points a founded install of an earlier build at `warden upgrade` instead of stocking from the walk", async () => {
  const { t, stockReads } = foundedWalk({ ReleaseSha256: "a".repeat(64), KernelSha256: "b".repeat(64) });
  expect(await setupDispatch(t.args("plan"), t.deps)).toBe(1);
  expect(t.errors()).toContain(`\`${releaseCommand("upgrade", undefined, [], "v0.1.0-alpha.3")}\``);
  expect(t.errors()).not.toContain(ALPHA2_NO_UPGRADE);
  expect(t.text()).not.toMatch(/approve A03|until approvers|Releases/);
  expect(stockReads).not.toHaveBeenCalled();
});

it.each(["wardensec-hub", "wardensec-gate"])(
  "names an unread %s and the retry command before carrying on",
  async (stack) => {
    const { t, stockReads } = foundedWalk({ ReleaseSha256: "a".repeat(64), KernelSha256: "b".repeat(64) }, stack);
    const random = vi.spyOn(Math, "random").mockReturnValue(0);
    expect(await setupDispatch(t.args("plan"), t.deps).finally(() => random.mockRestore())).toBe(65);
    expect(t.errors()).toContain("SOURCE_READ_UNREAD");
    expect(t.errors()).toContain(`cloudformation:DescribeStacks for ${stack} is unread`);
    expect(t.errors()).toContain("Throttling");
    expect(t.errors()).toContain("Nothing was approved or changed.");
    expect(t.errors()).toMatch(/Next:\n {2}warden .*setup go/m);
    expect(t.errors()).not.toContain(ALPHA2_NO_UPGRADE);
    expect(t.errors()).not.toContain("warden upgrade");
    expect(t.text()).not.toMatch(/approve A03|until approvers|Releases/);
    expect(stockReads).not.toHaveBeenCalled();
  },
);

describe("answering a question this release added", () => {
  it.each([false, true])("keeps every saved answer when adding one question (preflight=%s)", async (localOnly) => {
    // The file that predates a question reports which ones are new and tells the operator to run
    // `warden setup answers --<the new flag> <value>`. That instruction was a lie: the write path dropped the whole
    // file when it failed to parse, so the command it printed reported every OTHER question as unanswered. A real
    // install met this twice in one afternoon.
    const dir = makeTempDir("warden-migrate-");
    // nodeGroupName became a default; the question taken away here is one setup still asks.
    const older: Record<string, unknown> = { ...ANSWERS };
    delete older.stateRetentionDays;
    writeFileSync(join(dir, "answers.json"), JSON.stringify(older), "utf8");

    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        "--state-retention-days",
        "30",
        ...(localOnly ? ["--launcher-local-only"] : []),
      ],
      {
        env: { AWS_REGION: "eu-central-1" },
        stdout: (s) => void out.push(s),
        stderr: (s) => void err.push(s),
        exists: () => false,
        isTTY: false,
        loader: () => {
          throw new Error("Reading credentials is unnecessary for this migration");
        },
      },
    );

    expect({ code, err: err.join("") }).toEqual({ code: 0, err: "" });
    const written = JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")) as Record<string, unknown>;
    expect(written.stateRetentionDays).toBe("30");
    // Everything that was already answered is still answered, with the value it had; the answers deleted are dropped
    // and the file is written at version 2.
    const deleted = new Set(["v", "releaseBucket", "release", "repositoryUrl"]);
    for (const [key, value] of Object.entries(older)) {
      if (!deleted.has(key)) expect({ key, v: written[key] }).toEqual({ key, v: value });
    }
    expect(written.v).toBe(2);
    expect(written).not.toHaveProperty("releaseBucket");
  });
});

describe("warden setup plan", () => {
  it("reads the environment, prints every step with its state, and names the one command that approves the cursor", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("plan"), h.deps)).toBe(0);
    const text = h.text();
    expect(text).toContain("0 of 2 steps are done, read from your environment just now.");
    expect(text).toMatch(/A01 +Your address/);
    expect(text).toContain("running");
    expect(text).toMatch(/A02 +Delegate your domain/);
    expect(text).toContain("hand-off");
    expect(text).toContain("Hand-off A02 — Delegate your domain");
    expect(text).toContain("Ask the person named in the step summary to complete this step.");
    expect(text).toMatch(pinned("setup show", " --step A02"));
    expect(text).toContain("NEXT: A01 — Your address");
    expect(text.replace(/\n +/g, " ")).toMatch(pinned("setup do", " --step A01 --plan-sha <hash> --yes"));
    // An empty account is the ordinary first-run state: one line, never a failure's heading and reason.
    expect(text).toContain("The 12 checklist rows read the console; they fill in after A10.");
    expect(text).not.toContain("could not be read");
    expect(text).not.toContain("no stack named wardensec-edge");
  });

  it.each([false, true])("puts a stale profile warning near the top (TTY %s)", async (tty) => {
    const deps = {
      loader: loaderFor({}),
      env: { AWS_REGION: "eu-central-1", WARDEN_SESSION_EXPIRES: "profile-file:2026-09-12T11:10:00Z" },
      stdoutIsTTY: tty,
      stdoutColumns: () => 80,
    };
    for (const argv of [[], ["show", "--step", "A02"], ["whoami"]]) {
      const h = walkHarness(deps);
      expect(await setupDispatch(h.args(...argv), h.deps)).toBe(0);
      const lines = h.text().split("\n");
      expect(lines.slice(0, 5).some((line) => line.startsWith("! Session may be expired"))).toBe(argv[0] !== "whoami");
      expect(
        lines.filter((line) => outsideCommands(line).length > (tty ? 80 : 100)),
        argv.join(" "),
      ).toEqual([]);
    }
  });

  it("asks the questions before it asks AWS anything, when nothing has been answered", async () => {
    const h = harness();
    const dir = makeTempDir("warden-none-");
    expect(await setupDispatch(["setup", "plan", "--journal", dir], h.deps)).toBe(65);
    expect(h.text()).toMatch(
      /^Warden runs on Fargate in its own VPC\.[\s\S]*Warden has no answers for this install yet/,
    );
    expect(h.text()).toMatch(pinned("setup answers"));
  });

  it("setup lists five flags without writing answers", async () => {
    for (const isTTY of [false, true]) {
      const h = harness({ isTTY });
      const dir = makeTempDir("warden-none-");
      expect(await setupDispatch(["setup", "--journal", dir], h.deps), `isTTY ${isTTY}`).toBe(0);
      expect(h.text()).toContain("Warden has no answers for this install yet");
      const lines = h.text().split("\n");
      expect(Math.max(...lines.map((line) => outsideCommands(line).length))).toBeLessThanOrEqual(100);
      expect(lines.flatMap((line) => line.match(/^ {2}--[a-z-]+(?= {2})/) ?? []).map((line) => line.trim())).toEqual([
        "--watch-scope",
        "--zone",
        "--first-operator-email",
        "--state-retention-days",
        "--hosting",
      ]);
      expect(lines.filter((line) => line.startsWith("  --"))).toHaveLength(5);
      expect(h.text()).not.toMatch(/watchScope|firstOperatorEmail|stateRetentionDays/);
      expect(h.errors()).toBe("");
      expect(existsSync(join(dir, "answers.json"))).toBe(false);
    }
  });

  it("refuses to act in one region and describe another", async () => {
    const h = walkHarness();
    writeFileSync(join(h.dir, "answers.json"), JSON.stringify({ ...ANSWERS, region: "eu-west-1" }), "utf8");
    expect(await setupDispatch(h.args("plan"), h.deps)).toBe(65);
    expect(h.errors()).toContain("will not act in one region and describe another");
    expect(h.errors()).toContain("AWS_REGION=eu-west-1");
    expect(h.errors()).not.toContain("--region");
  });

  it("resumes cluster access using the host journal and preserves the EKS answers", async () => {
    const files = memoryIo();
    const host = "/work/warden-journal";
    const h = harness({
      files,
      env: { AWS_REGION: ANSWERS.region, AWS_PROFILE: "example-mfa", [JOURNAL_HOST_VAR]: host },
    });
    const file = join(SETUP_JOURNAL_DIR, "answers.json");
    const saved = JSON.stringify({ ...ANSWERS, region: "eu-west-1" });
    files.write(file, saved);
    expect(await setupDispatch(["setup", "eks-access"], h.deps), h.errors()).toBe(65);
    expect(h.errors()).toContain("Set AWS_REGION=eu-west-1 and repeat the same command");
    expect(h.errors()).toContain(join(host, "answers.json"));
    expect(h.errors()).not.toContain(file);
    expect(h.errors()).not.toMatch(/delete|--region/);
    expect(h.errors()).toMatch(pinned("setup answers", " --set region=eu-central-1"));
    expect(files.read(file)).toBe(saved);

    const change = harness({ files, env: h.deps.env });
    expect(
      await setupDispatch(["setup", "answers", "--set", "region=eu-central-1"], change.deps),
      change.errors(),
    ).toBe(0);
    expect(JSON.parse(files.read(file))).toMatchObject({
      v: 2,
      region: ANSWERS.region,
      cluster: ANSWERS.cluster,
      zone: ANSWERS.zone,
    });
    expect(change.text()).toContain("setup eks-access");
  });

  it("refuses a catalog whose hash does not match what the release records", async () => {
    const h = walkHarness();
    expect(await setupDispatch([...h.args("plan"), "--expect-acts-sha", "f".repeat(64)], h.deps)).toBe(65);
    expect(h.errors()).toContain("is not the one the release records");
    expect(h.text()).toBe("Watch scope: Only this account.\n");
  });
});

describe("warden setup show", () => {
  it("words a session token's unknown expiry on the step card as the session card does", async () => {
    const env = { AWS_REGION: "eu-central-1", WARDEN_SESSION_EXPIRES: "unknown" };
    const h = walkHarness({ env, loader: loaderFor({}) });
    expect(await setupDispatch(h.args("show", "--step", "A02"), h.deps)).toBe(0);
    expect(h.text()).toContain("expires unknown — the AWS CLI exports none for this session token");
    expect(h.text()).not.toContain("did not reach setup");
  });

  it("prints the step summary for a hand-off and submits nothing, because there is nothing to submit", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("show", "--step", "A02"), h.deps)).toBe(0);
    const text = h.text();
    expect(text).toContain("A02 of 2:  Delegate your domain");
    expect(text).toContain("WILL NOT");
    expect(text).toContain("somebody else's step");
    // And it does NOT invite an act id: there is no call behind a hand-off for one to bind to.
    expect(text).not.toContain("type the step id");
    expect(text).toContain("Nothing here is Warden's to submit, so there is no step id to type.");
  });

  it("takes --step, and keeps --act as its hidden alias for one release", async () => {
    const viaStep = walkHarness();
    expect(await setupDispatch(viaStep.args("show", "--step", "A02"), viaStep.deps)).toBe(0);
    const viaAct = walkHarness();
    expect(await setupDispatch(viaAct.args("show", "--act", "A02"), viaAct.deps)).toBe(0);
    expect(viaAct.text()).toBe(viaStep.text());
    // What setup prints names the new flag only; the old one is typed by the harness and the skills, never offered.
    expect(viaStep.text()).not.toContain("--act");
  });

  it("says which steps exist when asked for one that does not", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("show", "--step", "A99"), h.deps)).toBe(64);
    expect(h.errors()).toContain("There is no step A99 in this release");
    expect(h.errors()).toContain("A01, A02");
  });
});

describe("warden setup do", () => {
  it("submits nothing for a step that is somebody else's, and says where its state comes from", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("do", "--step", "A02"), h.deps)).toBe(64);
    expect(h.errors()).toContain("nothing here for Warden to submit");
    expect(h.errors()).toContain("nobody has to tell Warden");
  });
});

describe("warden setup skip", () => {
  it("keeps the decision in the journal and nowhere else, and takes it back", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("skip", "--step", "A02", "--reason", "console only"), h.deps)).toBe(0);
    expect(h.text()).toContain("A02 — Delegate your domain is skipped");
    expect(h.text()).toContain("Nothing was created, changed or deleted in your account");
    const journal = readFileSync(join(h.dir, "journal.ndjson"), "utf8");
    expect(journal).toContain('"event":"skipped"');
    expect(journal).toContain("console only");

    // The decision has to survive a second run, because no read of AWS could recover it.
    const again = harness();
    expect(await setupDispatch(["setup", "plan", "--journal", h.dir, "--steps", h.acts], again.deps)).toBe(0);
    expect(again.text()).toContain("skipped");

    const back = harness();
    expect(
      await setupDispatch(["setup", "unskip", "--step", "A02", "--journal", h.dir, "--steps", h.acts], back.deps),
    ).toBe(0);
    expect(back.text()).toContain("is wanted again");
    expect(readFileSync(join(h.dir, "journal.ndjson"), "utf8")).toContain('"event":"unskipped"');
  });

  it("will not skip a step this release does not call optional", async () => {
    const h = walkHarness();
    expect(await setupDispatch(h.args("skip", "--step", "A01"), h.deps)).toBe(64);
    expect(h.errors()).toContain("is not optional in this release");
    expect(h.errors()).toContain("Nothing was changed");
  });
});

describe("warden setup answers", () => {
  it("writes, reads back and changes one answer, and asks AWS nothing", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const dir = makeTempDir("warden-answers-");
    const write = harness({ loader, releaseDir: eksReleaseDir });
    expect(
      await setupDispatch(
        [
          "setup",
          "answers",
          "--journal",
          dir,
          "--region",
          "eu-central-1",
          "--zone",
          "wardensec.example.com",
          ...EKS,
          "--cluster",
          "demo-cluster",
          // the defaults and what setup finds are typed only with --expert; the release, its bucket and the repository
          // URL are no answers at all.
          "--expert",
          "--where-dns-lives",
          "elsewhere",
          "--alert-email",
          "you@example.com",
          "--first-operator-email",
          "you@example.com",
          "--trail-log-group-name",
          "/aws/cloudtrail/org",
          "--wardensec-source-address-prefix",
          "10.42.7.",
          "--state-retention-days",
          "30",
          "--watch-scope",
          "this-account",
          "--console-provider",
          "alb-cognito",
          "--node-group-name",
          "wardensec",
        ],
        write.deps,
      ),
    ).toBe(0);
    expect(write.text()).toContain("demo-cluster");
    expect(write.text()).toMatch(/setup eks-access[\s\S]*setup go/);
    expect(loader).not.toHaveBeenCalled();

    const read = harness({ loader });
    expect(await setupDispatch(["setup", "answers", "--journal", dir], read.deps)).toBe(0);
    expect(read.text()).toContain("none of them decides whether a step is done");

    const change = harness({ loader });
    expect(
      await setupDispatch(["setup", "answers", "--journal", dir, "--set", "stateRetentionDays=400"], change.deps),
    ).toBe(0);
    expect(change.text()).toContain("400");
    expect(change.text()).toMatch(/setup eks-access[\s\S]*setup go/);

    const bad = harness({ loader });
    expect(await setupDispatch(["setup", "answers", "--journal", dir, "--set", "region=nowhere"], bad.deps)).toBe(65);
    expect(bad.errors()).toContain("Nothing was changed");
  });

  it("will not write a half-answered set", async () => {
    const dir = makeTempDir("warden-half-");
    const h = harness({
      releaseDir: eksReleaseDir,
      loader: vi.fn(() => Promise.reject(new Error("must not be asked"))),
    });
    expect(
      await setupDispatch(["setup", "answers", "--journal", dir, ...EKS, "--cluster", "demo-cluster"], h.deps),
    ).toBe(65);
    expect(h.errors()).toContain("These EKS choices have no answer yet");
    expect(h.errors()).not.toMatch(/asks four|six ECS/i);
    expect(existsSync(join(dir, "answers.json"))).toBe(false);
  });
});

// the hub's OrgId has a default, so a refused read of the organization must stop the act rather than let the default
// pin every endpoint to this account. Only AWSOrganizationsNotInUseException means "no organization".
describe("the hub step when the organization cannot be read", () => {
  function hubHarness(orgAnswer: { code: string } | { id: string }) {
    const calls: string[] = [];
    const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
    const loader = (pkg: string): Promise<unknown> => {
      if (pkg === "@aws-sdk/client-organizations") {
        return Promise.resolve({
          OrganizationsClient: class {
            send() {
              calls.push("organizations:DescribeOrganization");
              if ("id" in orgAnswer) return Promise.resolve({ Organization: { Id: orgAnswer.id } });
              return Promise.reject(
                Object.assign(new Error("refused"), { name: orgAnswer.code, $metadata: { httpStatusCode: 400 } }),
              );
            }
          },
          DescribeOrganizationCommand: class {
            constructor(readonly input: unknown) {}
          },
        });
      }
      if (pkg === "@aws-sdk/client-cloudformation") calls.push("cloudformation");
      return base(pkg);
    };
    const dir = makeTempDir("warden-walk-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify({ ...ANSWERS, watchScope: "organization" }), "utf8");
    const body = catalogueBody();
    const a01 = body.acts[0] as (typeof body.acts)[0] & { stack: { parameters: unknown[] } };
    a01.stack.parameters = [
      { name: "ZoneName", from: "zone" },
      { name: "OrgId", from: "organizationId" },
    ];
    const acts = join(dir, "acts.json");
    writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
    // before genesis the act goes to the gate in its bootstrap window, after setup resolves its values.
    const gate = clientShaped({
      executor: "gate" as const,
      send: (r: unknown) => {
        calls.push(`gate:${(r as { op: string }).op}`);
        return Promise.resolve({ ok: false as const, code: "GATE_ABSENT" as const, detail: "unused" });
      },
    });
    const h = harness({ loader, gate: () => gate });
    return { ...h, calls, args: (...rest: string[]) => ["setup", ...rest, "--journal", dir, "--steps", acts] };
  }

  for (const code of ["AccessDeniedException", "ThrottlingException"])
    it(`refuses to submit while the read answers ${code}, and submits nothing`, async () => {
      const h = hubHarness({ code });
      expect(await setupDispatch(h.args("do", "--step", "A01"), h.deps)).toBe(65);
      // Refused at the gate, before the template is read or a change set is planned.
      expect(h.errors()).not.toContain("cannot read the template");
      expect(h.calls).toContain("organizations:DescribeOrganization");
      expect(h.errors()).toContain(code);
      expect(h.errors()).toContain("Warden could not read your organization.");
      expect(h.errors()).toContain("Nothing was changed in AWS.");
      expect(h.calls).not.toContain("cloudformation:CreateChangeSet");
      expect(h.calls.filter((c) => c.startsWith("gate:"))).toEqual([]);
    });
});

// A17 decides before it plans, and so before its verifier zip is signed. With no ledger to fold there is no Defend
// choice to deploy, and `setup do` refuses without signing, simulating or planning anything.
describe("A17 under `setup do`", () => {
  it("is refused before anything is signed or planned when the ledger cannot be read", async () => {
    const pkgs: string[] = [];
    const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
    const sns = sdkLoader({ "sns:ListSubscriptionsByTopic": confirmedSetupRoute(ANSWERS.alertEmail) }).loader;
    const loader = (pkg: string): Promise<unknown> => {
      pkgs.push(pkg);
      return pkg === "@aws-sdk/client-sns" ? sns(pkg) : base(pkg);
    };
    const dir = makeTempDir("warden-walk-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const body = catalogueBody();
    body.acts.push({
      ...(body.acts[0] as (typeof body.acts)[0]),
      id: "A17",
      title: "Verifier and containment",
      optional: true,
      stack: {
        nameKey: "defend",
        templateFile: "wardensec-defend.yaml",
        templateSha256: "b".repeat(64),
        region: "session",
        capabilities: [],
        parameters: [{ name: "Release", from: "release" }],
      },
    } as (typeof body.acts)[0]);
    const acts = join(dir, "acts.json");
    writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
    const h = harness({ loader });
    expect(await setupDispatch(["setup", "do", "--step", "A17", "--journal", dir, "--steps", acts], h.deps)).toBe(65);
    expect(h.errors()).toContain("A17 is refused: The ledger could not be read");
    expect(pkgs).not.toContain("@aws-sdk/client-signer");
    expect(h.errors()).not.toContain("cannot read the template");
  });

  it.each(["pending", "mismatch", "read_failed"] as const)(
    "refuses Defend channel-opening A17 through setupDispatch when required alert route is %s",
    async (mode) => {
      const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
      const sns = sdkLoader({
        "sns:ListSubscriptionsByTopic": ({ TopicArn }) => {
          if (mode === "read_failed")
            throw Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
          return {
            Subscriptions: [
              {
                Protocol: "email",
                Endpoint: mode === "mismatch" ? "wrong@example.com" : ANSWERS.alertEmail,
                SubscriptionArn:
                  mode === "pending"
                    ? "PendingConfirmation"
                    : `${String(TopicArn)}:11111111-1111-4111-8111-111111111111`,
              },
            ],
          };
        },
      }).loader;
      const dir = makeTempDir("warden-walk-");
      writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
      const body = catalogueBody();
      body.acts.push(
        { ...(body.acts[0] as (typeof body.acts)[0]), id: "A02", title: "Base and gate" } as (typeof body.acts)[0],
        {
          ...(body.acts[0] as (typeof body.acts)[0]),
          id: "A17",
          title: "Verifier and containment",
          optional: true,
          stack: {
            nameKey: "defend",
            templateFile: "wardensec-defend.yaml",
            templateSha256: "b".repeat(64),
            region: "session",
            capabilities: [],
            parameters: [{ name: "Release", from: "release" }],
          },
        } as (typeof body.acts)[0],
      );
      const acts = join(dir, "acts.json");
      writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
      const h = harness({
        loader: (pkg) => (pkg === "@aws-sdk/client-sns" ? sns(pkg) : base(pkg)),
        sleep: () => Promise.resolve(),
      });
      expect(await setupDispatch(["setup", "do", "--step", "A17", "--journal", dir, "--steps", acts], h.deps)).toBe(65);
      expect(h.errors()).toContain("ALERTS_UNCONFIRMED");
      if (mode === "read_failed") expect(h.errors()).not.toContain("alerts confirm");
    },
  );
});

// A17b and A17c ring the install gate's bell after genesis and read back their own stacks. Before genesis there is no
// Defend reading to deploy, so `setup do` refuses with words and never rings.
describe("A17b and A17c under `setup do`", () => {
  it("is refused before the first signature, and the install service's reconcile trigger is never rung", async () => {
    const dir = makeTempDir("warden-walk-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const body = catalogueBody();
    for (const [id, title] of [
      ["A17b", "Defend's executor"],
      ["A17c", "Defend in each cluster"],
    ]) {
      const { stack: _stack, ...first } = body.acts[0] as (typeof body.acts)[0] & { stack?: unknown };
      body.acts.push({ ...first, id, title, kind: "local", optional: true } as (typeof body.acts)[0]);
    }
    const acts = join(dir, "acts.json");
    writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
    let rung = 0;
    const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
    const sns = sdkLoader({ "sns:ListSubscriptionsByTopic": confirmedSetupRoute(ANSWERS.alertEmail) }).loader;
    const h = harness({
      loader: (pkg) => (pkg === "@aws-sdk/client-sns" ? sns(pkg) : base(pkg)),
      refreshGate: () => ({
        consoleLink: () => "https://console.example.invalid/",
        port: {
          reconcile: () => {
            rung += 1;
            return Promise.resolve({ ok: true, seq: 1, notices: [] });
          },
        } as never,
      }),
    });
    for (const id of ["A17b", "A17c"]) {
      const code = await setupDispatch(["setup", "do", "--step", id, "--journal", dir, "--steps", acts], h.deps);
      expect(code, h.errors()).toBe(65);
      expect(h.errors()).toContain(
        `${id} is refused: Defend is deployed after the first signature, by the install service`,
      );
    }
    expect(rung).toBe(0);
  });
});

// Three questions; the region and the cluster confirmed and where DNS lives found, with the operator's session; the
// defaults and what is found settable only with --expert; and the setup code bound to your e-mail.
describe("setup asks three things", () => {
  function withEstate(clusters: string[], zones: { Name: string; Id?: string }[]) {
    const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
    const calls: string[] = [];
    const client = (name: string, answer: (action: string) => unknown) => ({
      [name]: class {
        send(command: { constructor: { name: string } }) {
          const action = command.constructor.name.replace(/Command$/, "");
          calls.push(action);
          return Promise.resolve(answer(action));
        }
      },
    });
    const commands = (...names: string[]) =>
      Object.fromEntries(
        names.map((n) => [
          `${n}Command`,
          {
            [`${n}Command`]: class {
              constructor(readonly input: unknown) {}
            },
          }[`${n}Command`],
        ]),
      );
    const loader = (pkg: string): Promise<unknown> => {
      if (pkg === "@aws-sdk/client-eks")
        return Promise.resolve({ ...client("EKSClient", () => ({ clusters })), ...commands("ListClusters") });
      if (pkg === "@aws-sdk/client-route-53")
        return Promise.resolve({
          ...client("Route53Client", (action) =>
            action === "ListResourceRecordSets"
              ? { ResourceRecordSets: [], IsTruncated: false }
              : {
                  HostedZones: zones.map((z, i) => ({ Id: `/hostedzone/Z${i + 1}`, ...z })),
                  IsTruncated: false,
                },
          ),
          ...commands("ListHostedZones", "ListHostedZonesByName", "ListResourceRecordSets"),
        });
      return base(pkg);
    };
    return { loader, calls };
  }
  const THREE = [
    "--zone",
    "wardensec.example.com",
    "--first-operator-email",
    "you@example.com",
    "--watch-scope",
    "this-account",
  ];

  it("asks for the missing answer before reading AWS", async () => {
    const dir = makeTempDir("warden-three-");
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const h = harness({ loader });
    expect(await setupDispatch(["setup", "answers", "--journal", dir, ...THREE], h.deps)).toBe(65);
    expect(h.errors()).toContain("--state-retention-days");
    expect(loader).not.toHaveBeenCalled();
  });

  it("confirms the only cluster and finds where DNS lives, then writes version 2", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
    const h = harness({ loader: estate.loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      ["setup", "answers", "--journal", dir, ...EKS, ...THREE, "--state-retention-days", "30"],
      h.deps,
    );
    expect({ code, err: h.errors() }).toEqual({ code: 0, err: "" });
    const written = JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")) as Record<string, unknown>;
    expect(written).toEqual({
      v: 2,
      region: "eu-central-1",
      zone: "wardensec.example.com",
      cluster: "demo-cluster",
      whereDnsLives: "route53-here",
      firstOperatorEmail: "you@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    });
    expect(h.text()).toContain("the only one there");
  });

  it("keeps elsewhere when the exact zone is the one the address stack made, through a re-run", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["demo-cluster"], [{ Name: "wardensec.example.com.", Id: "/hostedzone/Z0MADE" }]);
    const stack = {
      StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-address/1",
      StackName: "wardensec-address",
      StackStatus: "UPDATE_COMPLETE",
      CreationTime: new Date(0),
      Parameters: [{ ParameterKey: "WhereDnsLives", ParameterValue: "elsewhere" }],
      Outputs: [{ OutputKey: "ZoneId", OutputValue: "Z0MADE" }],
    };
    const loader = (pkg: string): Promise<unknown> =>
      pkg === "@aws-sdk/client-cloudformation"
        ? Promise.resolve({
            CloudFormationClient: class {
              send() {
                return Promise.resolve({ Stacks: [stack] });
              }
            },
            DescribeStacksCommand: class {
              constructor(readonly input: unknown) {}
            },
          })
        : estate.loader(pkg);
    for (const email of ["you@example.com", "ops@example.com"]) {
      const h = harness({ loader, releaseDir: eksReleaseDir });
      const args = [
        "--zone",
        "wardensec.example.com",
        "--first-operator-email",
        email,
        "--state-retention-days",
        "30",
        "--watch-scope",
        "this-account",
      ];
      expect(await setupDispatch(["setup", "answers", "--journal", dir, ...EKS, ...args], h.deps), h.errors()).toBe(0);
      expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")).whereDnsLives).toBe("elsewhere");
      if (email === "you@example.com") expect(h.text()).toContain("Z0MADE is the zone A08 made");
    }
  });

  // Live: `--console-ingress-cidrs` on EKS printed "consoleIngressCidrs: Invalid input: expected never, received string".
  it.each([
    [["--expert", "--console-ingress-cidrs", "203.0.113.0/24"]],
    [["--expert", "--console-ingress-cidrs", "203.0.113.0/24", "--signer-ingress-cidrs", "203.0.113.0/24"]],
    [["--expert", "--set", "consoleIngressCidrs=203.0.113.0/24"]],
  ])("refuses ECS-only admission answers on EKS in words, before reading AWS (%j)", async (extra) => {
    const dir = makeTempDir("warden-three-");
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const h = harness({ loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      ["setup", "answers", "--journal", dir, ...EKS, ...THREE, "--state-retention-days", "30", ...extra],
      h.deps,
    );
    expect(code).toBe(65);
    const said = h.errors();
    expect(said).toContain("--console-ingress-cidrs is for ECS hosting.");
    expect(said).toContain("load balancer's administrator-owned security group decide who reaches the console");
    expect(said).toContain("Nothing was written.");
    expect(said).not.toMatch(/expected never|Invalid input/);
    expect(loader).not.toHaveBeenCalled();
    expect(existsSync(join(dir, "answers.json"))).toBe(false);
  });

  it("takes --signer-ingress-cidrs on EKS: the signing page's own rule still narrows it", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
    const h = harness({ loader: estate.loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        ...EKS,
        ...THREE,
        "--state-retention-days",
        "30",
        "--expert",
        "--signer-ingress-cidrs",
        "203.0.113.0/24",
      ],
      h.deps,
    );
    expect({ code, err: h.errors() }).toEqual({ code: 0, err: "" });
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")).signerIngressCidrs).toBe("203.0.113.0/24");
  });

  // Live: answer flags with --set wrote the flags and dropped every --set without a word.
  it("keeps every --set given with answer flags on the offline edit, and asks AWS nothing", async () => {
    const dir = makeTempDir("warden-three-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
    const h = harness({ loader });
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        "--expert",
        "--signer-ingress-cidrs",
        "203.0.113.0/24",
        "--set",
        "noticeEmail=notice@example.com",
        "--set",
        "operatorPermissionSets=AdministratorAccess",
      ],
      h.deps,
    );
    expect({ code, err: h.errors() }).toEqual({ code: 0, err: "" });
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8"))).toMatchObject({
      signerIngressCidrs: "203.0.113.0/24",
      noticeEmail: "notice@example.com",
      operatorPermissionSets: "AdministratorAccess",
    });
    expect(h.text()).toContain("AdministratorAccess");
    expect(loader).not.toHaveBeenCalled();
  });

  it("keeps every --set given with answer flags when the answers are found with the session", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
    const h = harness({ loader: estate.loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        ...EKS,
        ...THREE,
        "--state-retention-days",
        "30",
        "--expert",
        "--set",
        "noticeEmail=notice@example.com",
        "--set",
        "operatorPermissionSets=*",
      ],
      h.deps,
    );
    expect({ code, err: h.errors() }).toEqual({ code: 0, err: "" });
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8"))).toMatchObject({
      cluster: "demo-cluster",
      noticeEmail: "notice@example.com",
      operatorPermissionSets: "*",
    });
  });

  it.each([
    [["--zone", "wardensec.example.com", "--set", "zone=other.example.com"], 64, "--zone and --set zone"],
    [["--zone", "wardensec.example.com", "--set", "nope=1"], 65, "nope is not a question Warden asks"],
    [["--zone", "wardensec.example.com", "--set", "alertEmail=pager@example.com"], 65, "--expert"],
    [["--zone", "wardensec.example.com", "--set", "operatorPermissionSets=a,b,c,d,e"], 65, "operatorPermissionSets"],
  ])(
    "refuses a --set it cannot keep beside answer flags, in words, and writes nothing (%j)",
    async (extra, exit, said) => {
      const dir = makeTempDir("warden-three-");
      writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
      const before = readFileSync(join(dir, "answers.json"), "utf8");
      const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
      const h = harness({ loader });
      expect(await setupDispatch(["setup", "answers", "--journal", dir, ...extra], h.deps)).toBe(exit);
      expect(h.errors()).toContain(said);
      expect(h.errors()).toMatch(/Nothing was (written|changed)/);
      expect(readFileSync(join(dir, "answers.json"), "utf8")).toBe(before);
      expect(loader).not.toHaveBeenCalled();
    },
  );

  // Live: answers saved without operatorPermissionSets under an IAM role session; only setup go then stopped.
  describe("operatorPermissionSets, said when the answers are saved", () => {
    const sts = (arn: string, inner: (pkg: string) => Promise<unknown>) => (pkg: string) =>
      pkg === "@aws-sdk/client-sts"
        ? Promise.resolve({
            STSClient: class {
              send() {
                return Promise.resolve({ Arn: arn, Account: ACCOUNT });
              }
            },
            GetCallerIdentityCommand: class {
              constructor(readonly input: unknown) {}
            },
          })
        : inner(pkg);
    const save = async (arn: string, extra: string[] = []) => {
      const dir = makeTempDir("warden-three-");
      const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
      const h = harness({ loader: sts(arn, estate.loader), releaseDir: eksReleaseDir });
      const code = await setupDispatch(
        ["setup", "answers", "--journal", dir, ...EKS, ...THREE, "--state-retention-days", "30", ...extra],
        h.deps,
      );
      return { code, err: h.errors(), text: h.text().replace(/\s+/g, " "), dir };
    };

    it("normalizes scripted email and zone values before EKS discovery", async () => {
      const out = await save("arn:aws:iam::123456789012:user/you", [
        "--zone",
        " WARDENSEC.Example.Com ",
        "--first-operator-email",
        " You@EXAMPLE.COM ",
      ]);
      expect(out.code, out.err).toBe(0);
      expect(JSON.parse(readFileSync(join(out.dir, "answers.json"), "utf8"))).toMatchObject({
        zone: "wardensec.example.com",
        firstOperatorEmail: "you@example.com",
      });
    });

    it("names the IAM role session setup go would stop for, and the command that sets them", async () => {
      const out = await save("arn:aws:sts::123456789012:assumed-role/wd-admin/session");
      expect({ code: out.code, err: out.err }).toEqual({ code: 0, err: "" });
      expect(out.text).toContain(
        "operatorPermissionSets is not set, and this session is the IAM role wd-admin, not an Identity Center permission set.",
      );
      expect(out.text).toContain("--expert --operator-permission-sets <names>");
    });

    it.each([
      [
        "an Identity Center session",
        "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you",
        [],
      ],
      ["an IAM user", "arn:aws:iam::123456789012:user/you", []],
      [
        "answered sets",
        "arn:aws:sts::123456789012:assumed-role/wd-admin/session",
        ["--expert", "--set", "operatorPermissionSets=Admin"],
      ],
      [
        "roles that already exist",
        "arn:aws:sts::123456789012:assumed-role/wd-admin/session",
        ["--expert", "--set", "operatorRoles=existing"],
      ],
    ])("says nothing for %s", async (_, arn, extra) => {
      const out = await save(arn, extra);
      expect({ code: out.code, err: out.err }).toEqual({ code: 0, err: "" });
      expect(out.text).not.toContain("operatorPermissionSets is not set");
    });

    it("says what decides it when the answers are saved offline, and still asks AWS nothing", async () => {
      const dir = makeTempDir("warden-three-");
      writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
      const loader = vi.fn(() => Promise.reject(new Error("must not be asked")));
      const h = harness({ loader });
      expect(
        await setupDispatch(["setup", "answers", "--journal", dir, "--set", "stateRetentionDays=60"], h.deps),
      ).toBe(0);
      const text = h.text().replace(/\s+/g, " ");
      expect(text).toContain("operatorPermissionSets is not set. setup go names the operator roles' sign-in from it");
      expect(text).toContain("--expert --operator-permission-sets <names>");
      expect(loader).not.toHaveBeenCalled();
    });
  });

  // Review: --set watchScope beside other answer flags was dropped from the placement check.
  it.each([
    ["this-account", "organization", 1],
    ["organization", "this-account", 0],
  ] as const)("moves stored answers from %s to %s with --set beside answer flags", async (from, to, placements) => {
    const dir = makeTempDir("warden-three-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify({ ...ANSWERS, watchScope: from }), "utf8");
    const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
    const reads: string[] = [];
    const loader = (pkg: string): Promise<unknown> =>
      pkg === "@aws-sdk/client-organizations"
        ? Promise.resolve({
            OrganizationsClient: class {
              send() {
                reads.push("DescribeOrganization");
                return Promise.resolve({ Organization: { Id: "o-abcdefghij", MasterAccountId: "999999999999" } });
              }
            },
            DescribeOrganizationCommand: class {
              constructor(readonly input: unknown) {}
            },
          })
        : estate.loader(pkg);
    const h = harness({ loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        "--zone",
        "wardensec.example.com",
        "--state-retention-days",
        "45",
        "--set",
        `watchScope=${to}`,
      ],
      h.deps,
    );
    expect({ code, err: h.errors() }).toEqual({ code: 0, err: "" });
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8"))).toMatchObject({
      watchScope: to,
      stateRetentionDays: "45",
    });
    expect(reads.filter((r) => r === "DescribeOrganization").length >= placements).toBe(true);
    if (placements === 0) expect(h.text()).not.toContain("The Watch scope changed");
  });

  // Review: discovery replaced an invalid typed DNS choice instead of refusing it.
  it("refuses an invalid typed value before discovery, and writes nothing", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["demo-cluster"], [{ Name: "example.com." }]);
    const h = harness({ loader: estate.loader, releaseDir: eksReleaseDir });
    const code = await setupDispatch(
      [
        "setup",
        "answers",
        "--journal",
        dir,
        ...EKS,
        ...THREE,
        "--state-retention-days",
        "30",
        "--expert",
        "--set",
        "whereDnsLives=invalid",
      ],
      h.deps,
    );
    expect(code).toBe(65);
    expect(h.errors()).toContain("whereDnsLives:");
    expect(h.errors()).toContain("Nothing was written.");
    expect(existsSync(join(dir, "answers.json"))).toBe(false);
    // Refused before discovery: no cluster or DNS read was made for an answer already invalid.
    expect(
      estate.calls.filter((c) =>
        ["ListClusters", "ListHostedZones", "ListHostedZonesByName", "ListResourceRecordSets"].includes(c),
      ),
    ).toEqual([]);
  });

  it("offers a pick list when the region has several clusters, and writes nothing", async () => {
    const dir = makeTempDir("warden-three-");
    const estate = withEstate(["b", "a"], []);
    const h = harness({ loader: estate.loader, releaseDir: eksReleaseDir });
    expect(
      await setupDispatch(
        ["setup", "answers", "--journal", dir, ...EKS, ...THREE, "--state-retention-days", "30"],
        h.deps,
      ),
    ).toBe(65);
    expect(h.errors()).toContain("--cluster a");
    expect(existsSync(join(dir, "answers.json"))).toBe(false);
  });

  it("refuses a default or a found value without --expert, and takes it with", async () => {
    const dir = makeTempDir("warden-three-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const plain = harness();
    expect(
      await setupDispatch(["setup", "answers", "--journal", dir, "--alert-email", "pager@example.com"], plain.deps),
    ).toBe(64);
    expect(plain.errors()).toContain("--expert");
    const expert = harness();
    expect(
      await setupDispatch(
        ["setup", "answers", "--journal", dir, "--expert", "--alert-email", "pager@example.com"],
        expert.deps,
      ),
    ).toBe(0);
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")).alertEmail).toBe("pager@example.com");
  });

  it("binds the setup code to your e-mail once your answers are on file", async () => {
    const dir = makeTempDir("warden-three-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const counting = (n: number) => Uint8Array.from({ length: n }, (_, i) => i);
    const h = harness({
      drawBytes: counting,
      stdoutIsTTY: true,
      loader: () => Promise.reject(new Error("no AWS for setup code")),
    });
    expect(await setupDispatch(["setup", "code", "--journal", dir], h.deps)).toBe(0);
    const bound = drawSetupCode(counting, "you@example.com");
    expect(bound.owner_fp).not.toBeNull();
    expect(h.text()).toContain(bound.commitment);
    expect(h.text()).not.toContain(drawSetupCode(counting).commitment);
    expect(h.text()).not.toContain(bound.words.join(" "));
    for (const word of bound.words) expect(h.text() + h.errors()).not.toMatch(new RegExp(`\\b${word}\\b`));
    const saved = readFileSync(join(dir, readdirSync(dir).find((n) => n.startsWith("setup-words-")) as string), "utf8");
    expect(saved).toContain(bound.words.join(" "));
    expect(saved).toContain("binds the owner address");
  });
});

// (wiring audit 2, B15): after genesis `setup show` prints the install gate's own plan of the act's stack, by the
// gate's `plan` op over Lambda Invoke, and applies nothing. The ledger is read the way every act reads it (the hub
// stack's install id and generation, then position 0 of its authority bucket), and the gate answering is the real
// handler over the fake estate (src/setup/__fixtures__/gate-head.ts).
describe("warden setup show after the first signature", () => {
  it("previews the founded stack and requires a keeper-signed plan", async () => {
    const { foundedWorld, gateHeadAt } = await import("./__fixtures__/gate-head.js");
    const { headGateClient } = await import("./gate-client.js");
    const w = foundedWorld();
    const head = gateHeadAt(w);
    const base = loaderFor({ expiration: new Date("2026-09-12T14:52:00.000Z") });
    const cmd = (name: string) => ({
      [name]: class {
        constructor(readonly input: unknown) {}
      },
    });
    const loader = (pkg: string): Promise<unknown> => {
      if (pkg === "@aws-sdk/client-cloudformation") {
        return Promise.resolve({
          CloudFormationClient: class {
            send(c: { constructor: { name: string }; input: { StackName?: string } }) {
              if (c.constructor.name === "DescribeStacksCommand" && c.input.StackName === "wardensec-hub") {
                return Promise.resolve({
                  Stacks: [
                    {
                      StackId: "arn:aws:cloudformation:eu-central-1:123456789012:stack/wardensec-hub/fixture",
                      StackName: "wardensec-hub",
                      StackStatus: "UPDATE_COMPLETE",
                      CreationTime: new Date(0),
                      Parameters: [
                        { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
                        { ParameterKey: "AuthorityGeneration", ParameterValue: "01" },
                      ],
                    },
                  ],
                });
              }
              return Promise.reject(
                Object.assign(new Error("does not exist"), {
                  name: "ValidationError",
                  $metadata: { httpStatusCode: 400 },
                }),
              );
            }
          },
          ...cmd("DescribeStacksCommand"),
        });
      }
      if (pkg === "@aws-sdk/client-s3") {
        return Promise.resolve({
          S3Client: class {
            send(command: { constructor: { name: string } }) {
              return Promise.resolve(
                command.constructor.name === "ListObjectVersionsCommand"
                  ? { Versions: [{ Key: "r/000000000000.json" }], IsTruncated: false }
                  : { Body: new Uint8Array([1]) },
              );
            }
          },
          ...cmd("GetObjectCommand"),
          ...cmd("ListObjectVersionsCommand"),
        });
      }
      if (pkg === "@aws-sdk/client-organizations") {
        return Promise.resolve({
          OrganizationsClient: class {
            send() {
              return Promise.resolve({ Organization: { Id: "o-abcdef1234", MasterAccountId: "999999999999" } });
            }
          },
          ...cmd("DescribeOrganizationCommand"),
        });
      }
      return base(pkg);
    };
    const dir = makeTempDir("warden-show-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
    const body = catalogueBody();
    const hub = body.acts[0] as (typeof body.acts)[0] & { stack: Record<string, unknown> };
    hub.stack = { ...hub.stack, nameKey: "hub", templateFile: "wardensec-hub.yaml" };
    const acts = join(dir, "acts.json");
    writeFileSync(acts, JSON.stringify({ ...body, sha256: catalogueSha256(body as never) }), "utf8");
    const h = harness({
      loader,
      gate: () => headGateClient(head.invoke),
      releaseDir: () => {
        const parsed = parseReleaseText(w.rel.text);
        if (!parsed.ok) throw new Error(parsed.code);
        return {
          release: {
            verified: { release_sha256: w.rel.sha, text: parsed.text, manifest: w.rel.m },
            read: (name: string) => w.rel.contents.get(name) ?? null,
          },
        } as never;
      },
    });
    const show = [
      "setup",
      "show",
      "--step",
      "A01",
      "--parameter",
      "FlowLogBucket=logs",
      "--journal",
      dir,
      "--steps",
      acts,
    ];
    expect(await setupDispatch(show, h.deps), h.errors()).toBe(0);
    const text = h.text();
    expect(text).toContain("(install service in your account)");
    expect(text).toContain("The install service read this preview.");
    expect(text).toContain("After founding, sign a deployment plan for wardensec-hub.");
    expect(text.replace(/\s+/g, " ")).toContain("the --parameter values given here are not used.");
    expect(head.sent).toContainEqual(expect.objectContaining({ op: "plan", preview: true }));
    expect(text).not.toContain("approve it:");
    const doStep = [
      "setup",
      "do",
      "--step",
      "A01",
      "--journal",
      dir,
      "--steps",
      acts,
      "--plan-sha",
      "a".repeat(64),
      "--yes",
    ];
    expect(await setupDispatch(doStep, h.deps)).toBe(65);
    expect(h.errors()).toContain("After founding, sign a deployment plan for wardensec-hub.");
    expect(head.sent.map(({ op }) => op)).not.toContain("apply");
    expect(w.executed).toEqual([]);
  });
});
