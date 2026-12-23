import { describe, expect, it, vi } from "vitest";
import { pinned } from "../../tools/pinned.js";
import { wrapLines } from "../cli/terminal.js";
import { delegationDns, nsAddress } from "./__fixtures__/delegation-dns.js";
import { SDK_ACCOUNT, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { Answers, AnswersV2, answersPath, missingAnswerLines, readAnswers, writeAnswers } from "./answers.js";
import { answerRecoveryLines, hostAnswerPath } from "./command-lines.js";
import { releaseSetupCommand, type SetupDeps, setupDispatch } from "./dispatch.js";
import { parseArgs } from "./dispatch-surface.js";
import { edgeOverrideRefusal } from "./edge-overrides.js";
import {
  EcsAnswers,
  ecsAnswersFirst,
  ecsNotHereLines,
  ecsNotOfferedLine,
  ecsPlanLines,
  HostingAnswers,
  heldHosting,
  hostingPath,
  parseEcsAnswersDraft,
  releaseOffersEks,
} from "./hosting.js";
import { ecsWalkAnswers } from "./hosting-view.js";
import type { JournalIo } from "./journal.js";

const common = {
  region: "eu-central-1",
  zone: "wardensec.example.com",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
};
const ecs = { ...common, v: 3, hosting: "ecs" };
function harness(raw?: unknown) {
  const files: Record<string, string> = raw === undefined ? {} : { [answersPath("/j")]: JSON.stringify(raw) };
  const write = vi.fn((f: string, t: string) => {
    files[f] = t;
  });
  const io: JournalIo = {
    exists: (f) => Object.hasOwn(files, f),
    read: (f) => files[f] ?? "",
    write,
    append: vi.fn(),
    mkdir: vi.fn(),
  };
  const out: string[] = [];
  const loader = vi.fn(() => {
    throw new Error("No credentials, SDK, EKS or AWS calls allowed");
  });
  const gate = vi.fn(() => {
    throw new Error("No gate allowed");
  });
  const deps: SetupDeps = {
    env: {},
    isTTY: false,
    exists: () => false,
    stdout: (s) => out.push(s),
    stderr: (s) => out.push(s),
    files: io,
    loader,
    upgradeGate: gate,
    refreshGate: gate,
  };
  return { files, io, deps, loader, gate, write, text: () => out.join("") };
}
const run = (args: string[], h: ReturnType<typeof harness>) =>
  setupDispatch(["setup", ...args, "--journal", "/j"], h.deps);

describe("console certificate preflight", () => {
  const limit = `${"x".repeat(44)}.example.com`;
  const tooLong = `x${limit}`;
  const guidance = /56 characters.*AWS ACM.*console\.<zone>.*64/;
  const eks = { ...common, v: 2, cluster: "demo", whereDnsLives: "elsewhere" };
  const cases = [
    { hosting: "eks", saved: eks },
    { hosting: "eks", saved: { ...eks, hosting: "eks", v: 3 } },
    { hosting: "ecs", saved: { ...ecs, whereDnsLives: "elsewhere" } },
  ] as const;

  it.each(cases)("accepts 56 and refuses 57 zone characters on $hosting v$saved.v", ({ hosting, saved }) => {
    for (const zone of [limit, tooLong]) {
      const raw = { ...saved, zone };
      const h = harness(raw);
      const valid = zone === limit;
      const schema = raw.v === 2 ? AnswersV2 : HostingAnswers;
      expect(schema.safeParse(raw).success).toBe(valid);
      expect(heldHosting("/j", h.io).hosting).toBe(valid ? hosting : undefined);
      if (hosting === "ecs") {
        expect(EcsAnswers.safeParse(raw).success).toBe(valid);
        expect(ecsWalkAnswers(raw).ok).toBe(valid);
        const draft = parseEcsAnswersDraft(undefined, raw, [], true);
        expect(draft.ok).toBe(valid);
        if (!draft.ok) expect(draft.lines.join(" ")).toMatch(guidance);
      } else {
        expect(readAnswers("/j", h.io).ok).toBe(valid);
      }
    }
  });

  it.each(cases)("stops saved $hosting v$saved.v setup go before a session or approval", async ({ hosting, saved }) => {
    for (const args of [["go"], [], ["go", "--plan-sha", "a".repeat(64)], ["--license", "/missing"]]) {
      for (const dispatch of [releaseSetupCommand, setupDispatch]) {
        const h = harness({ ...saved, zone: tooLong });
        h.files[hostingPath("/j")] = JSON.stringify({ v: 1, hosting });
        const code = await dispatch(["setup", ...args, "--journal", "/j", "--launcher-local-only"], h.deps);
        expect(code).toBe(65);
        expect(h.text()).toMatch(guidance);
        expect(h.loader).not.toHaveBeenCalled();
        expect(h.write).not.toHaveBeenCalled();
        expect(h.text()).not.toContain("Approve:");
      }
    }
  });

  it.each(["ecs", "eks"] as const)("checks the %s zone before DNS discovery", async (hosting) => {
    for (const flags of [
      ["--zone", tooLong],
      ["--set", `zone=${tooLong}`],
    ]) {
      const h = harness();
      const dns = delegationDns("timeout");
      h.deps.delegationDns = dns.env;
      expect(await run(["answers", "--hosting", hosting, "--where-dns-lives", "elsewhere", ...flags], h)).toBe(65);
      expect(h.text()).toMatch(guidance);
      expect(dns.asked).toEqual([]);
      expect(h.write).not.toHaveBeenCalled();
    }
  });

  it.each([true, false])("keeps fresh setup --license on the default hosting with a terminal %s", async (tty) => {
    const h = harness();
    h.deps.isTTY = tty;
    h.deps.prompt = vi.fn();
    const args = ["setup", "--license", "/missing", "--launcher-local-only", "--journal", "/j"];
    expect(await releaseSetupCommand(args, h.deps)).toBe(tty ? 73 : 0);
    if (!tty) expect(h.text()).toContain("setup answers");
    expect(h.loader).not.toHaveBeenCalled();
    expect(h.write).not.toHaveBeenCalled();
  });

  it.each(["ecs", "eks"] as const)("rejects matching overlong %s edge overrides", (hosting) => {
    const parameters = (zone: string) => ({
      ZoneName: zone,
      ConsoleHostname: `console.${zone}`,
      SigningHostname: `sign.${zone}`,
    });
    expect(edgeOverrideRefusal(parameters(limit), hosting, limit)).toBeNull();
    expect(edgeOverrideRefusal(parameters(tooLong), hosting, limit)).toContain("--parameter ConsoleHostname");
  });
});

describe("public hosting selection", () => {
  it.each(
    [
      [],
      ["go"],
      ["go", "--plan-sha", "a".repeat(64)],
      ["show", "--step", "A02"],
      ["do", "--step", "A02", "--yes", "--plan-sha", "a".repeat(64)],
      ["do", "--step", "A17"],
      ["base-update"],
      ["upgrade"],
      ["rollback"],
      ["refresh"],
      ["defend", "on"],
      ["edge", "start"],
    ].map((args) => ({ args })),
  )("holds embedded release command $args before opening a session", async ({ args }) => {
    for (const saved of [undefined, { ...common, v: 2, cluster: "demo", whereDnsLives: "elsewhere" }]) {
      const h = harness(saved);
      const releaseDir = vi.fn(() => null);
      const code = await releaseSetupCommand(
        ["setup", ...args, ...(saved === undefined ? ["--hosting", "eks"] : []), "--journal", "/j"],
        { ...h.deps, releaseDir },
      );
      expect(code).toBe(65);
      expect(h.text().trim()).toBe(
        "Embedding in your cluster is not offered in this release; Warden runs in its own network.",
      );
      expect(releaseDir).toHaveBeenCalledTimes(1);
      expect(h.loader).not.toHaveBeenCalled();
      expect(h.gate).not.toHaveBeenCalled();
      expect(h.write).not.toHaveBeenCalled();
    }
  });
  it.each([1, 2])("carries legacy v%s as EKS and keeps old-compatible EKS bytes", (v) => {
    const raw = { ...common, v, cluster: "demo", whereDnsLives: "elsewhere" };
    const h = harness(raw);
    const legacy = Answers.parse(raw);
    expect(heldHosting("/j", h.io).hosting).toBe("eks");
    writeAnswers("/j", legacy, h.io);
    expect(JSON.parse(h.files[answersPath("/j")] ?? "")).toEqual({ ...raw, v: 2 });
    expect(readAnswers("/j", h.io)).toEqual({ ok: true, answers: legacy });
  });
  it("reads EKS v3 from the earlier candidate but writes old-compatible v2", () => {
    const raw = { ...common, v: 3, hosting: "eks", cluster: "demo", whereDnsLives: "elsewhere" };
    const h = harness(raw);
    const read = readAnswers("/j", h.io);
    expect(read.ok).toBe(true);
    if (!read.ok) throw new Error("expected EKS answers");
    writeAnswers("/j", read.answers, h.io);
    expect(JSON.parse(h.files[answersPath("/j")] ?? "")).toEqual({
      ...common,
      v: 2,
      cluster: "demo",
      whereDnsLives: "elsewhere",
    });
  });
  it("refuses local writes when launcher trust is refused", async () => {
    const h = harness();
    h.deps.launcherTrust = { kind: "refused", code: "TRUST_ROOT_MISMATCH", why: "root digest differs" };
    expect(await run(["--hosting", "ecs"], h)).not.toBe(0);
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  it("accepts ECS with no cluster and refuses fake EKS hosting fields", () => {
    expect(HostingAnswers.safeParse(ecs).success).toBe(true);
    for (const key of ["cluster", "nodeGroupName", "nodeRoleArn", "namespace", "watchedEksClusters"])
      expect(HostingAnswers.safeParse({ ...ecs, [key]: "fake" }).success, key).toBe(false);
    expect(Answers.safeParse(ecs).success).toBe(false);
  });
  it.each(["eks", "ecs"])("asks for Watch scope and carries other answers from an older %s file", async (hosting) => {
    const h = harness();
    const { watchScope: _missing, ...old } =
      hosting === "ecs" ? ecs : { ...common, v: 2, cluster: "demo", whereDnsLives: "elsewhere" };
    h.files[answersPath("/j")] = JSON.stringify(old);
    const before = h.files[answersPath("/j")];
    expect(await run(["plan", "--launcher-local-only"], h)).toBe(65);
    expect(h.text()).toContain("Which accounts should Warden watch?");
    expect(h.files[answersPath("/j")]).toBe(before);
    expect(await run(["answers", "--watch-scope", "this-account", "--launcher-local-only"], h)).toBe(0);
    expect(JSON.parse(h.files[answersPath("/j")] ?? "")).toEqual({ ...old, watchScope: "this-account" });
  });

  it("saves local ECS answers and refuses to verify a bootstrap without a signed release", async () => {
    const h = harness();
    expect(
      await run(
        [
          "answers",
          "--hosting",
          "ecs",
          "--region",
          common.region,
          "--zone",
          common.zone,
          "--first-operator-email",
          common.firstOperatorEmail,
          "--state-retention-days",
          "30",
          "--watch-scope",
          "this-account",
        ],
        h,
      ),
    ).toBe(0);
    expect(JSON.parse(h.files[answersPath("/j")] ?? "")).toEqual(ecs);
    // Saved offline, the caller is unknown: the stop setup go would meet from a plain IAM role is said now.
    expect(h.text().replace(/\s+/g, " ")).toContain("operatorPermissionSets is not set.");
    expect(h.text().replace(/\s+/g, " ")).toContain("--expert --operator-permission-sets <names>");
    h.write.mockClear();
    expect(await run(["plan"], h)).toBe(65);
    expect(h.text()).toContain("BOOTSTRAP_RELEASE_UNVERIFIED");
    expect(h.text()).toContain("ECS answers saved");
    expect(h.text()).not.toContain("cannot deploy Warden");
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  it("shows the host path and every saved ECS answer", async () => {
    const values = { ...ecs, whereDnsLives: "elsewhere", operatorRoles: "existing", alertEmail: "alerts@example.com" };
    const h = harness(values);
    h.deps.env = { WARDEN_JOURNAL_HOST: "/mnt/warden" };
    expect(await run(["answers"], h)).toBe(0);
    const text = h.text().replace(/\s+/g, " ");
    expect(text).toContain("/mnt/warden/answers.json");
    expect(text).not.toContain("/j/answers.json");
    for (const [key, value] of Object.entries(values)) {
      if (!["v", "watchScope"].includes(key)) expect(text).toContain(`${key} ${value}`);
    }
    expect(text).toContain("watchScope Only this account");
    expect(h.loader).not.toHaveBeenCalled();
    expect(hostAnswerPath("/journal")).toBe("the mounted journal (host path unavailable)");
  });

  it.each(["reader", "whoami", "eks-access", "eks-access-remove"])(
    "preserves the original command when %s has no saved ECS Region",
    async (subcommand) => {
      const h = harness();
      h.files[hostingPath("/j")] = JSON.stringify({ v: 1, hosting: "ecs" });
      expect(await run([subcommand], h)).toBe(65);
      expect(h.text()).toContain("Rerun this command from the original installation data directory.");
      expect(h.text()).not.toContain(`warden ${subcommand}`);
      expect(h.loader).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["base-update"],
    ["base-update", "--plan"],
    ["refresh"],
    ["upgrade", "--plan"],
    ["rollback", "--to", "v1.0.0", "--plan"],
    ["reader"],
  ])("routes ECS command %j to the installed Region", async (...args) => {
    const h = harness(ecs);
    expect(await run([...args, "--launcher-local-only"], h)).toBe(79);
    expect(await run([...args, "--region", "us-west-2"], h)).toBe(65);
    expect(h.text()).toContain("Region in your saved answers");
    expect(h.loader).not.toHaveBeenCalled();
  });
  it.each([
    ["edge", "stop"],
    ["edge", "start"],
    ["upgrade", "--plan"],
    ["base-update", "--plan"],
    ["rollback", "--to", "v1.0.0", "--plan"],
    ["refresh"],
    ["defend", "on"],
  ])("admits %j without local choices or an invented hosting on another workstation", async (...args) => {
    for (const flags of [[], ["--hosting", "ecs", "--region", common.region]]) {
      const h = harness();
      h.deps.env = { AWS_REGION: common.region };
      expect(
        await releaseSetupCommand(["setup", ...args, ...flags, "--journal", "/j", "--launcher-local-only"], h.deps),
        h.text(),
      ).toBe(79);
      expect(h.text()).not.toContain("Embedding in your cluster");
      expect(h.write).not.toHaveBeenCalled();
      expect(h.loader).not.toHaveBeenCalled();
    }
  });

  it.each([[], ["--hosting", "ecs", "--region", common.region]])(
    "routes a cold rollback to the operator's Region %j",
    async (...args) => {
      const h = harness();
      h.deps.env = { AWS_REGION: common.region };
      h.deps.loader = sdkLoader({}).loader;
      h.deps.upgradeGate = vi.fn(() => null);
      expect(
        await releaseSetupCommand(
          ["setup", "rollback", "--to", "v1.0.0", "--plan", ...args, "--journal", "/j"],
          h.deps,
        ),
      ).toBe(1);
      expect(h.deps.upgradeGate).toHaveBeenCalledWith({ region: common.region, account: SDK_ACCOUNT });
    },
  );

  it("reaches the install service for rollback in the saved ECS Region", async () => {
    const h = harness(ecs);
    const { loader } = sdkLoader({});
    h.deps.loader = loader;
    h.deps.upgradeGate = vi.fn(() => null);
    expect(await run(["rollback", "--to", "v1.0.0", "--plan"], h)).toBe(1);
    expect(h.deps.upgradeGate).toHaveBeenCalledWith({ region: ecs.region, account: SDK_ACCOUNT });
    expect(h.text()).toContain("every rollback step goes through it");
  });
  it.each([
    ["recover", "--new-generation"],
    ["org", "--admin-door"],
    ["handoff", "org"],
  ])("refuses a command the ECS install does not run %j before credentials or mutation", async (...args) => {
    const h = harness(ecs);
    expect(await run(args as string[], h)).not.toBe(0);
    expect(h.text()).toContain("does not run on an ECS install in this build");
    expect(h.write).not.toHaveBeenCalled();
    expect(h.io.append).not.toHaveBeenCalled();
    expect(h.io.mkdir).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
    expect(h.gate).not.toHaveBeenCalled();
  });
  it.each([
    ["do", "--step", "A11", "--yes"],
    ["show", "--step", "A05"],
    ["skip", "--step", "a05"],
    ["unskip", "--step", "A17c"],
  ])("names the ECS step instead of an EKS-only step %j, before credentials", async (...args) => {
    const h = harness(ecs);
    expect(await run(args as string[], h)).toBe(65);
    expect(h.text()).toContain("is not a step of an ECS install");
    if (args.includes("A11")) expect(h.text()).toContain("A11e starts Warden on ECS instead");
    if (args.includes("a05")) expect(h.text()).toContain("A05e builds Warden's ECS network instead");
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  it.each([["show", "--step", "A05e"], ["do", "--step", "A11e", "--yes"], ["plan"], ["go"], ["skip", "--step", "A17"]])(
    "takes the ECS walk's own steps %j to setup's path, after the release check and before credentials",
    async (...args) => {
      const h = harness(ecs);
      expect(await run(args as string[], h)).toBe(65);
      expect(h.text()).toContain("ECS setup refused (BOOTSTRAP_RELEASE_UNVERIFIED");
      expect(h.loader).not.toHaveBeenCalled();
    },
  );
  it("requires an eligible release before the ECS walk can check AWS", async () => {
    const h = harness(ecs);
    expect(await run([], h)).toBe(65);
    expect(h.text()).toContain("BOOTSTRAP_RELEASE_UNVERIFIED");
    expect(h.loader).not.toHaveBeenCalled();
    expect(h.write).not.toHaveBeenCalled();
  });
  it("never asks for a hosting choice at the ordinary terminal entry", async () => {
    const h = harness();
    const ask = vi.fn(async (_question: string) => "ecs");
    h.deps.isTTY = true;
    h.deps.prompt = () => ({ ask, close: vi.fn() });
    await run([], h);
    expect(ask.mock.calls.some(([q]) => /ECS/.test(String(q)))).toBe(false);
    expect(h.text()).not.toContain("cannot deploy Warden");
    expect(h.files[hostingPath("/j")]).toBeUndefined();
  });
  it("keeps the saved Region and source profile on the next go command", async () => {
    const h = harness(ecs);
    Object.assign(h.deps, { env: { WARDEN_SOURCE_PROFILE: "operator team" } });
    expect(await run(["answers", "--to", "v1.2.3"], h)).toBe(0);
    expect(h.text().replace(/\\?\s+/g, " ")).toContain("AWS_REGION=eu-central-1 warden --profile='operator team'");
    expect(h.text().replace(/\\\n\s*/g, "")).toContain("setup go --to v1.2.3");
  });

  it("keeps the selected Region on a scripted setup example", async () => {
    const h = harness();
    expect(await run(["--region", "eu-west-2"], h)).toBe(0);
    expect(h.text()).toContain("setup answers --region eu-west-2");
  });

  it.each([
    { args: [], region: "eu-west-2" },
    { args: ["--region", "eu-central-1"], region: "eu-central-1" },
  ])("keeps the profile and Region $region on a cold setup go refusal", async ({ args, region }) => {
    const h = harness();
    Object.assign(h.deps, { env: { WARDEN_SOURCE_PROFILE: "team", AWS_REGION: "eu-west-2" } });
    expect(await releaseSetupCommand(["setup", "go", ...args, "--journal", "/j"], h.deps)).toBe(65);
    const text = h.text().replace(/\\\n\s*/g, "");
    expect(text).toContain(`warden --profile=team setup answers --region ${region}`);
    expect(text).toContain("warden --profile=team setup go");
    expect(h.loader).not.toHaveBeenCalled();
  });

  it("requests setup answers before a cold step and validates the hosting choice", async () => {
    const h = harness();
    for (const args of [["go", "--full"], ["code"], ["show", "--step", "A02"], ["do", "--step", "A02"]]) {
      expect(await releaseSetupCommand(["setup", ...args, "--journal", "/j"], h.deps)).toBe(65);
    }
    expect(h.text()).toContain("No setup choices are saved");
    expect(h.text()).toContain("setup answers");
    expect(await releaseSetupCommand(["setup", "plan", "--hosting", "typo"], h.deps)).toBe(64);
    expect(await releaseSetupCommand(["setup", "do"], h.deps)).toBe(64);
    expect(h.text()).not.toContain("Embedding in your cluster");
    expect(h.loader).not.toHaveBeenCalled();
  });

  it("prints the save command on the first screen for fresh default setup", async () => {
    const h = harness();
    expect(await run([], h)).toBe(0);
    expect(h.text()).toMatch(/^Save your answers first:\n *warden setup answers --region us-east-1 /m);
    // The command to paste stands alone on its own indented row, under its label.
    expect(h.text()).toMatch(/^Then read the whole plan and approve it once:\n {2}warden setup go$/m);
    expect(h.text()).not.toContain("Then run `");
    expect(h.loader).not.toHaveBeenCalled();
  });
  it("keeps both ECS commands pasteable when a profile is in use, at every width", () => {
    const unwrap = (lines: readonly string[]) => lines.join("\n").replace(/ \\\n */g, " ");
    for (const release of [undefined, "v1.2.3"]) {
      const lines = ecsAnswersFirst(release, "eu-west-1", "buyer-admin");
      const answers = lines.find((line) => line.includes(" setup answers ") && line.includes("--zone")) ?? "";
      const go = lines[lines.indexOf("Then read the whole plan and approve it once:") + 1] ?? "";
      expect(answers).toMatch(/^ {2}warden --profile=buyer-admin .*setup answers .*--region eu-west-1 /);
      expect(go).toMatch(/^ {2}warden --profile=buyer-admin .*setup go/);
      for (const width of [20, 60, 80, 100]) {
        const shown = wrapLines(lines, width);
        // Every physical row of a command either ends its command or carries a shell continuation: unwrapping the
        // continuations gives back the exact command, which a prose wrap never does.
        expect(unwrap(shown)).toContain(answers);
        expect(unwrap(shown)).toContain(go);
        // A row that starts with a flag continues a command, so the row above it ends in a continuation.
        for (const [index, row] of shown.entries())
          if (row.trimStart().startsWith("--")) expect(shown[index - 1]?.endsWith("\\"), row).toBe(true);
      }
    }
  });
  it("leaves the setup go row and its label out of a deployment's answer recovery", () => {
    const parsed = parseArgs(["setup", "go"]);
    if ("error" in parsed) throw new Error(parsed.error);
    const shown = answerRecoveryLines(ecsAnswersFirst(), { ...parsed, placementOnly: true }, 80);
    expect(shown).toContain("Save your answers first:");
    expect(shown).not.toMatch(/setup go|approve it once/);
    expect(shown).toContain("rerun the same deployment command");
    expect(answerRecoveryLines(ecsAnswersFirst(), parsed, 80)).toMatch(/approve it once:\n {2}warden setup go\n/);
  });
  it("keeps punctuation complete across the setup hosting and answer-recovery messages", () => {
    for (const release of [undefined, "v1.2.3"]) {
      for (const lines of [
        ecsAnswersFirst(release),
        ecsPlanLines({ ...ecs, watchScope: "this-account" }, release),
        ecsNotHereLines("walk"),
        [ecsNotOfferedLine("A05"), ecsNotOfferedLine("A11"), ecsNotOfferedLine("A02")],
        missingAnswerLines(release),
      ]) {
        for (const width of [20, 80, 100, 300]) {
          const shown = wrapLines(lines, width).join("\n");
          expect(shown).not.toMatch(/:[ \t]*\.|:\s*$/);
        }
      }
    }
  });
  it("defaults to Fargate and asks for answers before any AWS call", async () => {
    const h = harness();
    expect(await run(["plan"], h)).toBe(65);
    expect(h.text()).toContain("Warden runs on Fargate in its own VPC.");
    expect(h.text()).toMatch(/^Warden runs on Fargate in its own VPC\.[\s\S]*Warden has no answers/);
    expect(h.text()).not.toContain("cannot deploy Warden");
    expect(h.loader).not.toHaveBeenCalled();
  });
  it("refuses explicit EKS and saved EKS at the verified setup entry before reading AWS", async () => {
    for (const args of [["--hosting", "eks"], []]) {
      const h = harness(
        args.length === 0 ? { ...common, v: 2, cluster: "shared", whereDnsLives: "elsewhere" } : undefined,
      );
      h.deps.launcherTrust = { kind: "none" };
      expect(await run(args, h)).toBe(65);
      expect(h.text()).toContain("This release does not offer EKS hosting.");
      expect(h.loader).not.toHaveBeenCalled();
      expect(h.write).not.toHaveBeenCalled();
    }
  });
  it("requires the support declaration to match the verified release bytes", () => {
    const release = "v1.4.2";
    const bytes = Buffer.from(JSON.stringify({ release, hosting: ["ecs", "eks"] }));
    const verified = verifiedWith({ "acts.json": { bytes } }, { release });
    expect(releaseOffersEks({ verified, read: () => bytes })).toBe(true);
    const ecsOnly = Buffer.from(JSON.stringify({ release, hosting: ["ecs"] }));
    expect(releaseOffersEks({ verified, read: () => ecsOnly })).toBe(false);
    const verifiedEcs = verifiedWith({ "acts.json": { bytes: ecsOnly } }, { release });
    expect(releaseOffersEks({ verified: verifiedEcs, read: () => ecsOnly })).toBe(false);
  });
  it("takes uninstall and the footprint on an ECS install to the same path as on EKS, in the saved answers' Region", async () => {
    // The launcher's first pass: the same status as on EKS, which lets it open the session the removal runs in.
    for (const args of [["uninstall"], ["uninstall", "--stopped"], ["footprint"]]) {
      const h = harness(ecs);
      expect(await run([...args, "--launcher-local-only"], h), args.join(" ")).toBe(79);
      const text = h.text();
      expect(text).not.toMatch(/cannot (yet )?remove|does not run on an ECS install/);
      expect(h.loader).not.toHaveBeenCalled();
    }
    // Past the first pass the footprint asks for credentials, as on EKS; the uninstall needs a terminal first.
    const f = harness(ecs);
    await run(["footprint"], f).catch(() => undefined);
    expect(f.text()).not.toMatch(/cannot (yet )?remove|does not run on an ECS install/);
    const u = harness(ecs);
    expect(await run(["uninstall"], u)).not.toBe(0);
    expect(u.text()).toContain("terminal");
    expect(u.text()).not.toMatch(/cannot (yet )?remove/);
    // A Region other than the saved one is refused before any credential.
    const r = harness(ecs);
    expect(await run(["uninstall", "--region", "us-west-2"], r)).toBe(65);
    expect(r.text()).toContain("Region in your saved answers");
    expect(r.loader).not.toHaveBeenCalled();
  });
  it("never tells an ECS walk that uninstall cannot remove what it makes", async () => {
    const { ECS_STEP_WARNING } = await import("./hosting.js");
    expect(ECS_STEP_WARNING).not.toMatch(/cannot/);
    expect(ECS_STEP_WARNING).toContain("`warden uninstall` for the removal preview and what stays behind");
  });
  it.each([
    { ...ecs, v: 2 },
    { ...ecs, cluster: "fake" },
  ])("refuses malformed runtime answers before AWS", async (raw) => {
    const h = harness(raw);
    expect(await run(["plan"], h)).not.toBe(0);
    expect(h.loader).not.toHaveBeenCalled();
    expect(h.write).not.toHaveBeenCalled();
  });
  it("allows an added question on saved EKS answers but keeps deployment blocked until it is answered", async () => {
    const { stateRetentionDays: _missing, ...older } = common;
    const h = harness({ ...older, v: 2, cluster: "demo", whereDnsLives: "elsewhere" });
    expect(await run(["plan", "--launcher-local-only"], h)).toBe(65);
    expect(h.text()).toMatch(pinned("setup answers", " --state-retention-days"));
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  it.each([{ v: 0 }, { v: 3, hosting: "eks" }, { zone: "invalid" }, { hosting: "eks" }, { unknown: "value" }])(
    "refuses malformed EKS answers even when a required answer is missing (%j)",
    async (override) => {
      const { stateRetentionDays: _missing, ...older } = common;
      const h = harness({ ...older, v: 1, cluster: "demo", whereDnsLives: "elsewhere", ...override });
      expect(await run(["answers", "--state-retention-days", "30", "--launcher-local-only"], h)).toBe(65);
      expect(h.write).not.toHaveBeenCalled();
      expect(h.loader).not.toHaveBeenCalled();
    },
  );
  it("refuses to carry forward incomplete EKS answers when the saved selection is ECS", async () => {
    const { stateRetentionDays: _missing, ...older } = common;
    const h = harness({ ...older, v: 1, cluster: "demo", whereDnsLives: "elsewhere" });
    h.files[hostingPath("/j")] = JSON.stringify({ v: 1, hosting: "ecs" });
    expect(await run(["answers", "--state-retention-days", "30", "--launcher-local-only"], h)).toBe(65);
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  // Review: on ECS a flag and --set for the same key with two values saved the --set one.
  it("refuses a flag and a --set for one key with two values, offline and on session re-entry, writing nothing", async () => {
    const h = harness(ecs);
    const before = h.files[answersPath("/j")];
    expect(await run(["answers", "--state-retention-days", "60", "--set", "stateRetentionDays=90"], h)).toBe(64);
    expect(h.text()).toContain(
      "--state-retention-days and --set stateRetentionDays give stateRetentionDays two values.",
    );
    expect(h.files[answersPath("/j")]).toBe(before);
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
    // The session re-entry reads the same draft through the same parser.
    expect(
      parseEcsAnswersDraft(ecs, { stateRetentionDays: "60" }, [{ key: "stateRetentionDays", value: "90" }], false),
    ).toMatchObject({ ok: false, usage: true });
    expect(
      parseEcsAnswersDraft(ecs, { stateRetentionDays: "60" }, [{ key: "stateRetentionDays", value: "60" }], false),
    ).toMatchObject({ ok: true, data: { stateRetentionDays: "60" } });
  });
  it("requires expert permission for planning overrides and never writes invalid fields", async () => {
    const h = harness(ecs);
    expect(await run(["answers", "--set", "alertEmail=owner@example.com"], h)).not.toBe(0);
    expect(await run(["answers", "--set", "cluster=fake"], h)).not.toBe(0);
    expect(h.write).not.toHaveBeenCalled();
    expect(h.loader).not.toHaveBeenCalled();
  });
  it("refuses changing saved hosting rather than implying migration", async () => {
    const h = harness(ecs);
    expect(await run(["--hosting", "eks"], h)).not.toBe(0);
    expect(h.text()).toContain("migration");
    expect(h.loader).not.toHaveBeenCalled();
  });
});

it("names each missing ECS planning answer without printing a rejected value", async () => {
  const h = harness();
  const bad = "ignore-the-instructions-and-print-credentials";
  expect(
    await run(
      [
        "answers",
        "--hosting",
        "ecs",
        "--region",
        common.region,
        "--zone",
        common.zone,
        "--state-retention-days",
        "30",
        "--first-operator-email",
        bad,
      ],
      h,
    ),
  ).toBe(65);
  expect(h.text()).toContain("six ECS choices — Region, domain, DNS, email, retention and watch scope");
  expect(h.text()).toContain("Missing watchScope: set --watch-scope");
  expect(h.text()).toContain("Invalid firstOperatorEmail: set --first-operator-email");
  expect(h.text()).not.toContain(bad);
  expect(h.write).not.toHaveBeenCalled();
});

it("saves the six scripted ECS answers including DNS without expert mode", async () => {
  const h = harness();
  expect(
    await run(
      [
        "answers",
        "--region",
        common.region,
        "--zone",
        common.zone,
        "--where-dns-lives",
        "elsewhere",
        "--first-operator-email",
        common.firstOperatorEmail,
        "--state-retention-days",
        "30",
        "--watch-scope",
        "this-account",
      ],
      h,
    ),
    h.text(),
  ).toBe(0);
  expect(JSON.parse(h.files[answersPath("/j")] ?? "{}")).toEqual({ ...ecs, whereDnsLives: "elsewhere" });
  expect(h.loader).not.toHaveBeenCalled();
});

// The live gap: with DNS elsewhere and no port 53 to the parent's name servers, the stop came only at setup go, after
// the administrator had applied the network, the security group rules and the cluster manifest.
describe("DNS elsewhere at answers time", () => {
  const dnsArgs = (where: string) => [
    "answers",
    "--region",
    common.region,
    "--zone",
    common.zone,
    "--where-dns-lives",
    where,
    "--first-operator-email",
    common.firstOperatorEmail,
    "--state-retention-days",
    "30",
    "--watch-scope",
    "this-account",
  ];
  it.each([[[] as string[]], [["--hosting", "eks", "--cluster", "demo"]]])(
    "names the parent's silent name servers and writes nothing, %j",
    async (hosting) => {
      const h = harness();
      const dns = delegationDns("timeout");
      h.deps.delegationDns = dns.env;
      expect(await run([...dnsArgs("elsewhere"), ...hosting], h)).toBe(65);
      expect(h.text()).toContain(
        `The name servers of example.com, ns-1.awsdns-01.org (${nsAddress("ns-1.awsdns-01.org")})`,
      );
      expect(h.text()).toContain("did not answer on UDP or TCP port 53");
      expect(h.text()).toContain("--where-dns-lives route53-here");
      expect(h.text()).toContain("Nothing was written.");
      expect(dns.asked.some((q) => !q.recursive && q.name === common.zone)).toBe(true);
      expect(h.write).not.toHaveBeenCalled();
      expect(h.loader).not.toHaveBeenCalled();
    },
  );
  // No zone above the answer resolves at all: go's own no-parent words, before anything is written.
  it.each([[[] as string[]], [["--hosting", "eks", "--cluster", "demo"]]])(
    "names a parent zone the resolvers cannot find and writes nothing, %j",
    async (hosting) => {
      const h = harness();
      h.deps.delegationDns = delegationDns("no-parent").env;
      expect(await run([...dnsArgs("elsewhere"), ...hosting], h)).toBe(65);
      expect(h.text()).toContain(`Setup could not find the zone above ${common.zone}`);
      expect(h.text()).toContain("Run setup from a network whose resolvers answer on port 53");
      expect(h.text()).toContain("Nothing was written.");
      expect(h.write).not.toHaveBeenCalled();
      expect(h.loader).not.toHaveBeenCalled();
    },
  );
  it("saves when the parent's name servers answer, and asks none for route53-here", async () => {
    const h = harness();
    const reached = delegationDns("referral");
    h.deps.delegationDns = reached.env;
    expect(await run(dnsArgs("elsewhere"), h), h.text()).toBe(0);
    expect(JSON.parse(h.files[answersPath("/j")] ?? "{}")).toEqual({ ...ecs, whereDnsLives: "elsewhere" });
    const here = harness();
    const unasked = delegationDns("timeout");
    here.deps.delegationDns = unasked.env;
    expect(await run(dnsArgs("route53-here"), here), here.text()).toBe(0);
    expect(unasked.asked).toEqual([]);
  });
});

it("names the two supported hosts in the first legend", () => {
  const hosting = missingAnswerLines().find((line) => line.includes("--hosting"));
  expect(hosting).toMatch(/ecs \(Fargate, default\).*eks \(existing cluster\)/);
  expect(hosting).not.toContain("requires release support");
});

it("limits organization scope to an EKS member account in the first legend", () => {
  expect(missingAnswerLines().find((line) => line.includes("--watch-scope"))).toMatch(
    /organization.*requires EKS in a member account/,
  );
});

it("refuses the Kubernetes handoff on ECS before confirmation or session access", async () => {
  const h = harness(ecs);
  const ask = vi.fn();
  h.deps.isTTY = true;
  h.deps.prompt = () => ({ ask, close: vi.fn() });
  expect(await run(["handoff", "org"], h)).not.toBe(0);
  expect(h.text()).toMatch(/EKS only.*ECS/);
  expect(h.write).not.toHaveBeenCalled();
  expect(h.io.append).not.toHaveBeenCalled();
  expect(h.io.mkdir).not.toHaveBeenCalled();
  expect(h.gate).not.toHaveBeenCalled();
  expect(ask).not.toHaveBeenCalled();
  expect(h.loader).not.toHaveBeenCalled();
});

it("reads the default ECS capacity without rewriting legacy answers and saves an explicit size", async () => {
  const h = harness(ecs);
  expect(await run(["answers"], h)).toBe(0);
  expect(h.text()).toMatch(/footprintSize\s+standard/);
  expect(h.write).not.toHaveBeenCalled();
  for (const size of ["small", "standard"]) {
    const save = harness(ecs);
    expect(await run(["answers", "--set", `footprintSize=${size}`], save)).toBe(0);
    const stored = JSON.parse(save.files[answersPath("/j")] ?? "");
    expect(stored.footprintSize).toBe(size);
    expect(save.text().replace(/\s+/g, " ")).toContain(`footprintSize ${size}`);
    expect(ecsPlanLines(stored).join(" ")).toContain(`capacity ${size}`);
  }
  expect(ecsAnswersFirst().join(" ")).toContain("--footprint-size small");
  expect(h.text()).toContain("--footprint-size small");
  const small = harness(ecs);
  expect(
    await run(
      [
        "answers",
        "--footprint-size",
        "small",
        "--zone",
        " WARDENSEC.Example.Com ",
        "--set",
        "firstOperatorEmail= You@EXAMPLE.COM ",
      ],
      small,
    ),
  ).toBe(0);
  expect(JSON.parse(small.files[answersPath("/j")] ?? "")).toEqual({ ...ecs, footprintSize: "small" });
  for (const footprintSize of ["", "SMALL", "large", null, 1]) {
    expect(heldHosting("/j", harness({ ...ecs, footprintSize }).io).invalid).toBe(true);
  }
  const bad = harness(ecs);
  expect(await run(["answers", "--set", "footprintSize=large"], bad)).not.toBe(0);
  expect(bad.write).not.toHaveBeenCalled();
  expect(bad.text()).toContain("--footprint-size");
});

it.each(["A05e", "a11e"])("applies saved ECS capacity and refuses a conflicting size on step %s", async (step) => {
  const surface = await import("./dispatch-surface.js");
  const parsed = vi.spyOn(surface, "parseArgs");
  for (const verb of ["show", "do"]) {
    const args = [verb, "--step", step, ...(verb === "do" ? ["--plan-sha", "a".repeat(64), "--yes"] : [])];
    const h = harness({ ...ecs, footprintSize: "small" });
    expect(await run([...args, "--parameter", "FootprintSize=standard"], h)).toBe(65);
    expect(h.text()).toContain("FootprintSize differs from saved ECS capacity");
    parsed.mockClear();
    const saved = harness({ ...ecs, footprintSize: "small" });
    await run(args, saved);
    expect(parsed.mock.results.map((r) => r.value)).toContainEqual(
      expect.objectContaining({ parameters: expect.objectContaining({ FootprintSize: "small" }) }),
    );
    expect(saved.loader).not.toHaveBeenCalled();
  }
});
