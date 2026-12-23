import { chmodSync, mkdirSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { JOURNAL_HOST_VAR } from "../cli/mode.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { memoryIo } from "./__fixtures__/acts.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { verifiedWith, withEksHosting } from "./__fixtures__/verified.js";
import {
  APPROVED_PLAN_READS,
  approvedPlanSnapshot,
  assertApprovedReadAllowed,
  recordedSources,
} from "./approved-reads.js";
import { setupDispatch } from "./dispatch.js";
import { parseArgs } from "./dispatch-surface.js";
import {
  askGoApproval,
  GO_APPROVAL_ATTEMPTS,
  licenceEntryLines,
  readWhoamiAnswers,
  recordSavedLicensePath,
  resolveCarriedLicence,
  setupLicenceVerdict,
  setupWordsSavedLines,
  whoamiAnswersLine,
  writeSetupWordsFile,
} from "./entry.js";
import type { WholePlan } from "./go-plan.js";
import { setupHubPlacement } from "./org/org-entry.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

describe("private setup words", () => {
  it("writes the words mode 0600 and the printed lines never carry them", () => {
    const dir = makeTempDir("wd-entry-");
    const words = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike";
    const name = writeSetupWordsFile(dir, "abcdef0123456789rest", ["Save these 13 words now.", words]);
    expect(name).toBe("setup-words-abcdef0123456789.txt");
    expect(readFileSync(join(dir, name), "utf8")).toContain(words);
    expect(statSync(join(dir, name)).mode & 0o777).toBe(0o600);
    const printed = setupWordsSavedLines(dir, name).join("\n");
    expect(printed).not.toContain(words);
    expect(printed).toContain(name);
    expect(printed).toContain("Setup shows the path again at the end");
  });

  it("refuses an explicit words file that is group- or world-readable", () => {
    const dir = makeTempDir("wd-entry-");
    const wide = join(dir, "wide.txt");
    writeSetupWordsFile(dir, "key", ["x"]);
    chmodSync(join(dir, "setup-words-key.txt"), 0o644);
    expect(() => writeSetupWordsFile(dir, "key", ["x"], undefined, join(dir, "setup-words-key.txt"))).toThrow(
      /setup words file was not written/,
    );
    expect(wide).toContain("wide");
    // Check and write agree on one path: an explicit path in a subdirectory is written there, as named.
    const sub = join(dir, "sub");
    mkdirSync(sub);
    const named = join(sub, "my-words.txt");
    expect(writeSetupWordsFile(dir, "key", ["words"], undefined, named)).toBe(named);
    expect(readFileSync(named, "utf8")).toContain("words");
    expect(statSync(named).mode & 0o777).toBe(0o600);
    expect(setupWordsSavedLines(dir, named).join("\n")).toContain(named);
  });
});

describe("the bounded approval prompt", () => {
  const askFrom = (replies: string[]) => {
    const asked: string[] = [];
    return {
      asked,
      ask: (q: string) => {
        asked.push(q);
        return Promise.resolve(replies.shift() ?? "");
      },
    };
  };

  it("approves on a later attempt after a mistyped id", async () => {
    const { ask, asked } = askFrom(["deadbeef", "0123abcd"]);
    await expect(askGoApproval(ask, "0123abcd", false, "Approve: type 0123abcd ")).resolves.toEqual({
      kind: "approved",
      mfa: null,
    });
    expect(asked).toHaveLength(2);
  });

  it("cancels after three mistyped ids; an empty reply declines (approve later by hash)", async () => {
    const three = askFrom(["a", "b", "c", "0123abcd"]);
    await expect(askGoApproval(three.ask, "0123abcd", false, "Approve: type 0123abcd ")).resolves.toEqual({
      kind: "cancelled",
      attempts: GO_APPROVAL_ATTEMPTS,
    });
    const empty = askFrom([""]);
    await expect(askGoApproval(empty.ask, "0123abcd", false, "Approve: type 0123abcd ")).resolves.toEqual({
      kind: "declined",
      attempts: 1,
    });
  });
});

describe("one licence entry line", () => {
  it("names the intended product for a carried Defend licence", () => {
    expect(
      licenceEntryLines({ carried: true, defendLicensed: true, carryCommand: "setup go --license <path>" }),
    ).toEqual(["Intended product: Defend."]);
  });

  it("carries a licence explicitly loaded on an earlier setup command into setup go", () => {
    const dir = makeTempDir("wd-entry-licence-");
    const path = join(dir, "customer.license");
    const token = defendTestLicense("111122223333", Date.UTC(2026, 9, 1));
    writeFileSync(path, token, { mode: 0o600 });
    const io = memoryIo();
    recordSavedLicensePath(io, "/journal", path);
    // The mount the first launcher invocation loaded from is gone for the second, separate invocation:
    // the journal holds the licence content itself, so it still carries.
    unlinkSync(path);
    expect(io.read("/journal/setup-license.txt")).toBe(token.trim());
    const carried = resolveCarriedLicence({
      pending: { sealLicense: (text) => Buffer.from(text) },
      licensePath: undefined,
      account: "111122223333",
      nowMs: Date.UTC(2026, 9, 2),
      io,
      journalDir: "/journal",
      sidecarFile: "setup-test.sealed",
      journal: { lines: () => [] } as never,
    });
    expect(carried.defendLicensed).toBe(true);
    expect(carried.sealed?.toString()).toBe(token.trim());
    expect(
      licenceEntryLines({ carried: carried.sealed !== undefined, defendLicensed: true, carryCommand: "setup go" }),
    ).toEqual(["Intended product: Defend."]);
  });

  it("names the source, check time and state when a supplied licence cannot be carried", () => {
    const dir = makeTempDir("wd-entry-licence-drop-");
    const badPath = join(dir, "bad.license");
    writeFileSync(badPath, "not a licence at all", { mode: 0o600 });
    const nowMs = Date.UTC(2026, 9, 2, 3, 4, 5);
    const dropped = resolveCarriedLicence({
      pending: { sealLicense: (text) => Buffer.from(text) },
      licensePath: badPath,
      account: "111122223333",
      nowMs,
      io: memoryIo(),
      journalDir: "/journal",
      sidecarFile: "setup-test.sealed",
      journal: { lines: () => [] } as never,
    });
    expect(dropped.sealed).toBeUndefined();
    expect(dropped.check?.source).toBe(badPath);
    expect(dropped.check?.checkedAt).toBe(new Date(nowMs).toISOString());
    expect(dropped.check?.usable).toBe(false);
    const lines = licenceEntryLines({
      carried: false,
      defendLicensed: false,
      carryCommand: "setup go --license <license-file>",
      ...(dropped.check ? { check: dropped.check } : {}),
    });
    expect(lines[0]).toContain(badPath);
    expect(lines[0]).toContain(new Date(nowMs).toISOString());
    expect(lines[0]).toContain("cannot be carried");
    expect(lines[0]).toContain("unlicensed");
    expect(lines[0]).not.toContain("valid until");

    const otherPath = join(dir, "other.license");
    writeFileSync(otherPath, defendTestLicense(["9999", "8888", "7777"].join(""), Date.UTC(2026, 9, 1)), {
      mode: 0o600,
    });
    const bound = resolveCarriedLicence({
      pending: { sealLicense: (text) => Buffer.from(text) },
      licensePath: otherPath,
      account: "111122223333",
      nowMs,
      io: memoryIo(),
      journalDir: "/journal",
      sidecarFile: "setup-test.sealed",
      journal: { lines: () => [] } as never,
    });
    expect(bound.sealed).toBeUndefined();
    expect(bound.check?.words).toContain(`bound to account ${["9999", "8888", "7777"].join("")}, not this account`);
    const boundLine = licenceEntryLines({
      carried: false,
      defendLicensed: false,
      carryCommand: "setup go --license <license-file>",
      ...(bound.check ? { check: bound.check } : {}),
    })[0] as string;
    expect(boundLine).toContain(`bound to account ${["9999", "8888", "7777"].join("")}, not this account`);
    expect(boundLine).not.toContain("valid until");
    expect(boundLine.indexOf("bound to account")).toBeLessThan(boundLine.indexOf("unlicensed"));

    const goodPath = join(dir, "good.license");
    writeFileSync(goodPath, defendTestLicense("111122223333", Date.UTC(2026, 9, 1)), { mode: 0o600 });
    const carried = resolveCarriedLicence({
      pending: { sealLicense: (text) => Buffer.from(text) },
      licensePath: goodPath,
      account: "111122223333",
      nowMs,
      io: memoryIo(),
      journalDir: "/journal",
      sidecarFile: "setup-test.sealed",
      journal: { lines: () => [] } as never,
    });
    expect(carried.sealed).toBeDefined();
    expect(carried.check?.usable).toBe(true);
    expect(
      licenceEntryLines({
        carried: true,
        defendLicensed: true,
        carryCommand: "setup go",
        ...(carried.check ? { check: carried.check } : {}),
      })[0],
    ).toContain(`Licence from ${goodPath}, checked at ${new Date(nowMs).toISOString()}`);
  });

  it("keeps the already-drawn reason and Settings path for a valid licence supplied after words were drawn", () => {
    const dir = makeTempDir("wd-entry-licence-late-");
    const goodPath = join(dir, "good.license");
    writeFileSync(goodPath, defendTestLicense("111122223333", Date.UTC(2026, 9, 1)), { mode: 0o600 });
    const nowMs = Date.UTC(2026, 9, 2, 3, 4, 5);
    const late = resolveCarriedLicence({
      pending: null,
      licensePath: goodPath,
      account: "111122223333",
      nowMs,
      io: memoryIo(),
      journalDir: "/journal",
      sidecarFile: "setup-test.sealed",
      journal: { lines: () => [] } as never,
    });
    expect(late.sealed).toBeUndefined();
    expect(late.check?.usable).toBe(true);
    const line = licenceEntryLines({
      carried: false,
      defendLicensed: false,
      carryCommand: "setup go --license <license-file>",
      wordsDrawn: true,
      ...(late.check ? { check: late.check } : {}),
    })[0] as string;
    expect(line).toContain(goodPath);
    expect(line).toContain(new Date(nowMs).toISOString());
    expect(line).not.toContain("setup words are already drawn");
    expect(line).toContain("Settings › License › Add license");
  });

  it("does not remember a licence whose text does not verify", () => {
    const dir = makeTempDir("wd-entry-licence-bad-");
    const badPath = join(dir, "bad.license");
    writeFileSync(badPath, "not a licence at all", { mode: 0o600 });
    const io = memoryIo();
    recordSavedLicensePath(io, "/journal", badPath);
    expect(io.exists("/journal/setup-license.txt")).toBe(false);
  });

  const eksReleaseDir = () => {
    const release = withEksHosting({ verified: verifiedWith({}), read: () => null });
    return {
      release,
      bytes: { text: new Uint8Array(), json: new Uint8Array(), sigs: [], roots: [], indexes: [] },
    };
  };

  it.each(["ecs", "eks"] as const)(
    "%s: does not persist the licence when setup answers --license fails validation",
    async (hosting) => {
      const dir = makeTempDir(`wd-entry-answers-invalid-${hosting}-`);
      const licensePath = join(dir, "customer.license");
      writeFileSync(licensePath, defendTestLicense("111122223333", Date.UTC(2026, 9, 1)), { mode: 0o600 });
      const io = memoryIo();
      const err: string[] = [];
      const code = await setupDispatch(
        [
          "setup",
          "answers",
          "--hosting",
          hosting,
          "--region",
          "not-a-region",
          ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
          "--zone",
          "wardensec.example.test",
          "--where-dns-lives",
          "elsewhere",
          "--first-operator-email",
          "you@example.test",
          "--state-retention-days",
          "30",
          "--watch-scope",
          "this-account",
          "--license",
          licensePath,
        ],
        {
          files: io,
          env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
          stdout: () => undefined,
          stderr: (t) => void err.push(t),
          exists: () => false,
          isTTY: false,
          now: () => Date.UTC(2026, 9, 2),
          ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
        },
      );
      expect(code, err.join("")).not.toBe(0);
      expect(err.join("")).not.toContain("does not offer EKS hosting");
      expect(io.exists("/journal/setup-license.txt")).toBe(false);
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: persists validated licence content on local-only setup answers --license when answers succeed",
    async (hosting) => {
      const dir = makeTempDir(`wd-entry-answers-local-${hosting}-`);
      const token = defendTestLicense("111122223333", Date.UTC(2026, 9, 1));
      const licensePath = join(dir, "customer.license");
      writeFileSync(licensePath, token, { mode: 0o600 });
      const io = memoryIo();
      const err: string[] = [];
      const code = await setupDispatch(
        [
          "setup",
          "answers",
          "--hosting",
          hosting,
          "--region",
          "us-east-1",
          ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
          "--zone",
          "wardensec.example.test",
          "--where-dns-lives",
          "elsewhere",
          "--first-operator-email",
          "you@example.test",
          "--state-retention-days",
          "30",
          "--watch-scope",
          "this-account",
          "--launcher-local-only",
          "--license",
          licensePath,
        ],
        {
          files: io,
          env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
          stdout: () => undefined,
          stderr: (t) => void err.push(t),
          exists: () => false,
          isTTY: false,
          now: () => Date.UTC(2026, 9, 2),
          ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
        },
      );
      expect(code, err.join("")).toBe(0);
      expect(io.read("/journal/setup-license.txt")).toBe(token.trim());
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: display-only setup answers --license never writes or overwrites setup-license.txt",
    async (hosting) => {
      const dir = makeTempDir(`wd-entry-answers-display-${hosting}-`);
      const tokenA = defendTestLicense("111122223333", Date.UTC(2026, 9, 1));
      const tokenB = defendTestLicense("444455556666", Date.UTC(2026, 9, 1));
      const licenseA = join(dir, "a.license");
      const licenseB = join(dir, "b.license");
      writeFileSync(licenseA, tokenA, { mode: 0o600 });
      writeFileSync(licenseB, tokenB, { mode: 0o600 });
      const baseArgs = [
        "setup",
        "answers",
        "--hosting",
        hosting,
        "--region",
        "us-east-1",
        ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
        "--zone",
        "wardensec.example.test",
        "--where-dns-lives",
        "elsewhere",
        "--first-operator-email",
        "you@example.test",
        "--state-retention-days",
        "30",
        "--watch-scope",
        "this-account",
      ];
      const makeDeps = (io: ReturnType<typeof memoryIo>, err: string[]) => ({
        files: io,
        env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
        stdout: () => undefined,
        stderr: (t: string) => void err.push(t),
        exists: () => false,
        isTTY: false,
        now: () => Date.UTC(2026, 9, 2),
        ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
      });

      // Case 1: display with an existing saved licence A must keep A, never overwrite with B.
      const ioWithPrior = memoryIo();
      const err1: string[] = [];
      expect(
        await setupDispatch([...baseArgs, "--license", licenseA], makeDeps(ioWithPrior, err1)),
        err1.join(""),
      ).toBe(0);
      expect(ioWithPrior.read("/journal/setup-license.txt")).toBe(tokenA.trim());
      const err2: string[] = [];
      expect(
        await setupDispatch(
          ["setup", "answers", "--hosting", hosting, "--license", licenseB],
          makeDeps(ioWithPrior, err2),
        ),
        err2.join(""),
      ).toBe(0);
      expect(ioWithPrior.read("/journal/setup-license.txt")).toBe(tokenA.trim());

      // Case 2: display with valid saved answers and no prior licence must not create setup-license.txt.
      const ioWithoutPrior = memoryIo();
      const err3: string[] = [];
      expect(await setupDispatch(baseArgs, makeDeps(ioWithoutPrior, err3)), err3.join("")).toBe(0);
      expect(ioWithoutPrior.exists("/journal/setup-license.txt")).toBe(false);
      const err4: string[] = [];
      expect(
        await setupDispatch(
          ["setup", "answers", "--hosting", hosting, "--license", licenseB],
          makeDeps(ioWithoutPrior, err4),
        ),
        err4.join(""),
      ).toBe(0);
      expect(ioWithoutPrior.exists("/journal/setup-license.txt")).toBe(false);
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: session setup answers edit keeps prior licence when supplied licence is bound to another account",
    async (hosting) => {
      const dir = makeTempDir(`wd-entry-answers-wrong-acct-${hosting}-`);
      const tokenA = defendTestLicense("111122223333", Date.UTC(2026, 9, 1));
      const tokenB = defendTestLicense("444455556666", Date.UTC(2026, 9, 1));
      const licenseA = join(dir, "a.license");
      const licenseB = join(dir, "b.license");
      writeFileSync(licenseA, tokenA, { mode: 0o600 });
      writeFileSync(licenseB, tokenB, { mode: 0o600 });
      const io = memoryIo();
      const errSeed: string[] = [];
      expect(
        await setupDispatch(
          [
            "setup",
            "answers",
            "--hosting",
            hosting,
            "--region",
            "us-east-1",
            ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
            "--zone",
            "wardensec.example.test",
            "--where-dns-lives",
            "elsewhere",
            "--first-operator-email",
            "you@example.test",
            "--state-retention-days",
            "30",
            "--watch-scope",
            "this-account",
            "--license",
            licenseA,
          ],
          {
            files: io,
            env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
            stdout: () => undefined,
            stderr: (t) => void errSeed.push(t),
            exists: () => false,
            isTTY: false,
            now: () => Date.UTC(2026, 9, 2),
            ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
          },
        ),
        errSeed.join(""),
      ).toBe(0);
      expect(io.read("/journal/setup-license.txt")).toBe(tokenA.trim());

      const errEdit: string[] = [];
      const code = await setupDispatch(
        ["setup", "answers", "--hosting", hosting, "--set", "zone=new.example.test", "--license", licenseB],
        {
          files: io,
          env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
          stdout: () => undefined,
          stderr: (t) => void errEdit.push(t),
          exists: () => false,
          isTTY: false,
          now: () => Date.UTC(2026, 9, 2),
          ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
          loader: sdkLoader(
            {
              "cloudformation:DescribeStacks": () => {
                throw new SdkError("ValidationError", 400, "Stack does not exist");
              },
            },
            { Account: "111122223333", Arn: "arn:aws:sts::111122223333:assumed-role/Admin/s" },
          ).loader,
        },
      );
      expect(code, errEdit.join("")).toBe(0);
      expect(errEdit.join("")).toContain("111122223333");
      expect(io.read("/journal/setup-license.txt")).toBe(tokenA.trim());
    },
  );

  it.each(["ecs", "eks"] as const)(
    "%s: setup answers --license returns PARTIAL with retry guidance when saving or rereading the licence fails",
    async (hosting) => {
      const dir = makeTempDir(`wd-entry-answers-partial-${hosting}-`);
      const tokenA = defendTestLicense("111122223333", Date.UTC(2026, 9, 1));
      const tokenB = defendTestLicense("111122223333", Date.UTC(2026, 9, 2));
      const licenseA = join(dir, "a.license");
      const licenseB = join(dir, "b.license");
      writeFileSync(licenseA, tokenA, { mode: 0o600 });
      writeFileSync(licenseB, tokenB, { mode: 0o600 });

      const baseArgs = (lic: string) => [
        "setup",
        "answers",
        "--hosting",
        hosting,
        "--region",
        "us-east-1",
        ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
        "--zone",
        "wardensec.example.test",
        "--where-dns-lives",
        "elsewhere",
        "--first-operator-email",
        "you@example.test",
        "--state-retention-days",
        "30",
        "--watch-scope",
        "this-account",
        "--license",
        lic,
      ];

      // 1. Journal throws on setup-license.txt without prior licence -> PARTIAL (2) + warning, answers saved.
      const baseIo1 = memoryIo();
      const throwingIo1 = {
        ...baseIo1,
        write(path: string, body: string) {
          if (path.endsWith("setup-license.txt")) throw new Error("disk full");
          baseIo1.write(path, body);
        },
      };
      const err1: string[] = [];
      const code1 = await setupDispatch(baseArgs(licenseA), {
        files: throwingIo1,
        env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
        stdout: () => undefined,
        stderr: (t) => void err1.push(t),
        exists: () => false,
        isTTY: false,
        now: () => Date.UTC(2026, 9, 2),
        ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
      });
      expect(code1).toBe(2);
      expect(err1.join("")).toContain("Answers were saved");
      expect(err1.join("")).toContain("--license");
      expect(baseIo1.exists("/journal/setup-license.txt")).toBe(false);

      // 2. Journal throws on setup-license.txt WITH prior saved licence A -> PARTIAL (2), prior A kept.
      const baseIo2 = memoryIo();
      expect(
        await setupDispatch(baseArgs(licenseA), {
          files: baseIo2,
          env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
          stdout: () => undefined,
          stderr: () => undefined,
          exists: () => false,
          isTTY: false,
          now: () => Date.UTC(2026, 9, 2),
          ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
        }),
      ).toBe(0);
      const throwingIo2 = {
        ...baseIo2,
        write(path: string, body: string) {
          if (path.endsWith("setup-license.txt")) throw new Error("disk full");
          baseIo2.write(path, body);
        },
      };
      const err2: string[] = [];
      const code2 = await setupDispatch(
        ["setup", "answers", "--hosting", hosting, "--set", "stateRetentionDays=14", "--license", licenseB],
        {
          files: throwingIo2,
          env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
          stdout: () => undefined,
          stderr: (t) => void err2.push(t),
          exists: () => false,
          isTTY: false,
          now: () => Date.UTC(2026, 9, 2),
          ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
        },
      );
      expect(code2).toBe(2);
      expect(err2.join("")).toContain("Answers were saved");
      expect(baseIo2.read("/journal/setup-license.txt")).toBe(tokenA.trim());

      // 3. Licence file disappears between first read and second read -> PARTIAL (2) + warning.
      const vanishingPath = join(dir, `vanish-${hosting}.license`);
      writeFileSync(vanishingPath, tokenA, { mode: 0o600 });
      const baseIo3 = memoryIo();
      const vanishingIo = {
        ...baseIo3,
        write(path: string, body: string) {
          baseIo3.write(path, body);
          if (path.endsWith("answers.json")) unlinkSync(vanishingPath);
        },
      };
      const err3: string[] = [];
      const code3 = await setupDispatch(baseArgs(vanishingPath), {
        files: vanishingIo,
        env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
        stdout: () => undefined,
        stderr: (t) => void err3.push(t),
        exists: () => false,
        isTTY: false,
        now: () => Date.UTC(2026, 9, 2),
        ...(hosting === "eks" ? { releaseDir: eksReleaseDir } : {}),
      });
      expect(code3).toBe(2);
      expect(err3.join("")).toContain("Answers were saved");
      expect(err3.join("")).toContain("--license");
      expect(baseIo3.exists("/journal/setup-license.txt")).toBe(false);
    },
  );

  it("names the way to carry one before words are drawn, and post-install addition once drawn", () => {
    const before = licenceEntryLines({
      carried: false,
      defendLicensed: false,
      wordsDrawn: false,
      carryCommand: "warden setup --license <license-file>",
    });
    expect(before[0]).toMatch(/^License: unlicensed\./);
    expect(before[0]).toContain("warden setup --license <license-file>");
    const after = licenceEntryLines({
      carried: false,
      defendLicensed: false,
      wordsDrawn: true,
      carryCommand: "warden setup --license <license-file>",
    });
    expect(after[0]).not.toContain("To carry one, run:");
    expect(after[0]).toContain("Watch runs without one");
    expect(after[0]).toContain("Settings › License › Add license");
    expect(after[0]).not.toContain("words");
  });
});

describe("the post-approval read allow-list", () => {
  it("allows every listed read and refuses an unlisted one naming op and site", () => {
    for (const entry of APPROVED_PLAN_READS) {
      expect(() => assertApprovedReadAllowed(entry.op, entry.site)).not.toThrow();
      expect(entry.reason).toMatch(/^(guard_before_write|readback_of_run_change|verify_at_point_of_use)$/);
    }
    expect(() => assertApprovedReadAllowed("eks:DescribeCluster", "brandNewSite")).toThrow(
      /eks:DescribeCluster at brandNewSite is not on the approved-read list/,
    );
    expect(() => assertApprovedReadAllowed("route53:ListHostedZones", "resolveEstate")).toThrow(
      /not on the approved-read list/,
    );
  });

  it("takes recorded values and organization identity from the approval record", () => {
    const recorded = recordedSources({ committed: { ClusterName: "prod", Other: "x" } }, [
      { name: "ClusterName", from: "clusterName" as never },
      { name: "Missing", from: "clusterVpcId" as never },
    ]);
    expect([...recorded.entries()]).toEqual([["clusterName", "prod"]]);
    const plan = {
      account: ["1111", "2222", "3333"].join(""),
      region: "eu-west-2",
      watch_scope: "this-account",
      organization_id: "",
      organization_identity_id: "o-example12345",
      setup_license: undefined,
      acts: [{ id: "A02", committed: { OrgId: "" } }],
    } as unknown as WholePlan;
    const snapshot = approvedPlanSnapshot(plan);
    expect(snapshot.organizationId).toBe("");
    expect(snapshot.organizationIdentityId).toBe("o-example12345");
    expect(snapshot.committed.get("A02")).toEqual({ OrgId: "" });
  });
});

describe("the setup licence verdict and whoami line", () => {
  const account = ["1111", "2222", "3333"].join("");
  const now = Date.UTC(2026, 9, 1);

  it("admits only a usable licence for this account and names Defend only when licensed", () => {
    expect(setupLicenceVerdict(defendTestLicense(account, now), account, now)).toEqual({ usable: true, defend: true });
    expect(setupLicenceVerdict(defendTestLicense(["9999", "8888", "7777"].join(""), now), account, now)).toEqual({
      usable: false,
      defend: false,
    });
    expect(setupLicenceVerdict("malformed fixture", account, now)).toEqual({ usable: false, defend: false });
    expect(setupLicenceVerdict(null, account, now)).toEqual({ usable: false, defend: false });
  });

  it("reads saved ECS answers in their own format, never as absent", () => {
    const io = memoryIo();
    io.write(
      "/journal/answers.json",
      JSON.stringify({
        v: 3,
        hosting: "ecs",
        region: "eu-central-1",
        zone: "wardensec.example.com",
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "you@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      }),
    );
    const { read, hosting } = readWhoamiAnswers("/journal", io);
    expect(hosting).toBe("ecs");
    expect(read.ok).toBe(true);
    expect(whoamiAnswersLine(read, hosting, {} as never)).toContain("Your answers are on file.");
  });

  it("never reports unread saved answers as absent, and is hosting-aware", () => {
    const deps = {} as never;
    expect(whoamiAnswersLine({ ok: false, reason: "unreadable", message: "bad json" }, "eks", deps)).toContain(
      "could not be read (bad json)",
    );
    expect(whoamiAnswersLine({ ok: false, reason: "absent" }, "ecs", deps)).toContain("asks no questions");
    expect(whoamiAnswersLine({ ok: false, reason: "absent" }, "eks", deps)).toContain(
      "asks the questions a step needs",
    );
    expect(whoamiAnswersLine({ ok: true }, "eks", deps)).toContain("Your answers are on file.");
  });
});

describe("one setup entry and organization identity", () => {
  it("routes `setup --license` through the same planner as `setup go --license`", () => {
    const bare = parseArgs(["setup", "--license", "/licence/file"]);
    const go = parseArgs(["setup", "go", "--license", "/licence/file"]);
    expect(bare).toMatchObject({ command: "go", license: "/licence/file", fromWalk: true });
    expect(parseArgs(["setup", "--plan-sha", "a".repeat(64)])).toMatchObject({ command: "go" });
    expect(parseArgs(["setup", "--plan-sha", "a".repeat(64)])).not.toMatchObject({ fromWalk: true });
    expect(go).toMatchObject({ command: "go", license: "/licence/file" });
    const deployment = parseArgs([
      "setup",
      "--launcher-deployment",
      "https://example.test",
      "--license",
      "/licence/file",
    ]);
    expect(deployment).toMatchObject({ command: "walk", license: "/licence/file" });
    expect(parseArgs(["setup", "go", "--setup-words-file", "/tmp/words.txt"])).toMatchObject({
      setupWordsFile: "/tmp/words.txt",
    });
  });

  it("carries organization identity separately from a this-account Watch scope, including the management account", async () => {
    const account = ["1111", "2222", "3333"].join("");
    const member = ["4444", "5555", "6666"].join("");
    const awsFor = (master: string) =>
      ({
        call: async () => ({ Organization: { Id: "o-example12345", MasterAccountId: master } }),
      }) as never;
    await expect(setupHubPlacement(awsFor(account), account, "this-account")).resolves.toMatchObject({
      ok: true,
      orgId: "",
      identityOrgId: "o-example12345",
      management: true,
    });
    await expect(setupHubPlacement(awsFor(account), member, "this-account")).resolves.toMatchObject({
      ok: true,
      orgId: "",
      identityOrgId: "o-example12345",
      management: false,
    });
  });
});

describe("setup words host path and write-before-commit delivery", () => {
  const counting = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);
  const NOW = new Date("2026-11-07T04:00:00Z").getTime();
  const ANSWERS = {
    v: 2,
    region: "us-east-1",
    cluster: "demo-cluster",
    zone: "warden.example.test",
    firstOperatorEmail: "you@example.test",
    stateRetentionDays: "30",
    whereDnsLives: "elsewhere",
    watchScope: "this-account",
  };
  const none = () =>
    sdkLoader({
      "cloudformation:DescribeStacks": () => {
        throw new SdkError("ValidationError", 400);
      },
    }).loader;

  it("prints the words file at the host path the launcher mounted, not the container journal path", async () => {
    const files = memoryIo();
    files.write("/journal/answers.json", JSON.stringify(ANSWERS));
    const out: string[] = [];
    const exit = await setupDispatch(["setup", "code"], {
      files,
      env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example", [JOURNAL_HOST_VAR]: "/var/lib/wardensec/estate" },
      stdout: (t) => void out.push(t),
      stderr: (t) => void out.push(t),
      exists: () => false,
      isTTY: true,
      stdoutIsTTY: true,
      drawBytes: counting,
      now: () => NOW,
      loader: none(),
    });
    const line =
      out
        .join("")
        .split("\n")
        .find((l) => l.includes("saved privately at")) ?? "";
    expect(exit).toBe(0);
    expect(line).toContain("/var/lib/wardensec/estate/setup-words-");
  });

  it("reads every printed words location from the host journal path", () => {
    const text = readFileSync(new URL("./dispatch.ts", import.meta.url), "utf8");
    const calls = [...text.matchAll(/setupWordsSavedLines\(([^,]+),/g)].map((m) => m[1]?.trim() ?? "");
    expect(calls.length).toBeGreaterThan(0);
    for (const arg of calls) expect(arg, `setupWordsSavedLines(${arg}, ...)`).toMatch(/JOURNAL_HOST_VAR|hostDir/);
  });

  it("refuses cleanly and leaves no pending commitment when the setup words file cannot be written", async () => {
    const files = memoryIo();
    files.write("/journal/answers.json", JSON.stringify(ANSWERS));
    const write = files.write;
    files.write = (file, text) => {
      if (file.includes("setup-words-"))
        throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      write(file, text);
    };
    const out: string[] = [];
    const err: string[] = [];
    const exit = await setupDispatch(["setup", "code"], {
      files,
      env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: true,
      stdoutIsTTY: true,
      drawBytes: counting,
      now: () => NOW,
      loader: none(),
    });
    expect(exit).toBe(65);
    expect(err.join("")).toContain("SETUP_WORDS_UNWRITABLE");
    expect(err.join("")).toContain("ENOSPC");
    expect(files.files.get("/journal/founding-receipt.pending")).toBeUndefined();
  });

  it("writes real words files mode 0600 under umask 000 and never prints the words to the terminal", async () => {
    const dir = makeTempDir("wd-words-umask-");
    writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS));
    const old = process.umask(0);
    const out: string[] = [];
    try {
      const exit = await setupDispatch(["setup", "code", "--journal", dir], {
        env: { AWS_REGION: "us-east-1", AWS_PROFILE: "example" },
        stdout: (t) => void out.push(t),
        stderr: (t) => void out.push(t),
        exists: () => false,
        isTTY: false,
        stdoutIsTTY: false,
        drawBytes: counting,
        now: () => NOW,
        loader: none(),
      });
      expect(exit).toBe(0);
    } finally {
      process.umask(old);
    }
    const name = readdirSync(dir).find((n) => n.startsWith("setup-words-"));
    expect(name).toBeDefined();
    expect(statSync(join(dir, name as string)).mode & 0o777).toBe(0o600);
    const words = /\n([a-z]+(?: [a-z]+){26})\n/.exec(readFileSync(join(dir, name as string), "utf8"))?.[1];
    expect(words).toBeDefined();
    for (const w of (words as string).split(" ")) expect(out.join("")).not.toMatch(new RegExp(`\\b${w}\\b`));
    expect(readdirSync(dir).filter((n) => /\.[0-9a-f]{16,}$/.test(n))).toEqual([]);
  });
});
