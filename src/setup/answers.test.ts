import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { setupCommandHelp } from "../cli/catalogue.js";
import { wrapLines } from "../cli/terminal.js";
import { ECS_ONLY_ANSWER_KEYS } from "../model/setup-answer-options.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import {
  ANSWER_KEYS,
  ANSWER_QUESTIONS,
  Answers,
  ASKED_KEYS,
  alertEmailOf,
  answerLines,
  answersPath,
  CONFIRMED_KEYS,
  CONSOLE_REQUIRED,
  consoleProviderOf,
  DELETED_ANSWER_KEYS,
  DISCOVERED_KEYS,
  EksAnswersV2,
  EXPERT_KEYS,
  eksOnlyRefusal,
  expertChoices,
  flagFor,
  joinSetAnswers,
  missingAnswerLines,
  nodeGroupOf,
  normalizeAnswer,
  noticeEmailOf,
  OPTIONAL_ANSWER_QUESTIONS,
  ownerEmailOf,
  readAnswers,
  setAnswer,
  writeAnswers,
} from "./answers.js";
import { answerRecoveryLines, missingAnswerLinesFor } from "./command-lines.js";
import { parseArgs, type SetupDeps } from "./dispatch-surface.js";
import type { JournalIo } from "./journal.js";

// The questions are the operator's, they live beside the journal, and they decide nothing about whether an act is
// done — that is read from the estate every time. What they must never be is a place a secret can end up.

const GOOD = {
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

function memoryIo(files: Record<string, string> = {}): JournalIo & { files: Record<string, string> } {
  return {
    files,
    exists: (f) => Object.hasOwn(files, f),
    mkdir: () => undefined,
    read: (f) => files[f] ?? "",
    append: (f, t) => {
      files[f] = (files[f] ?? "") + t;
    },
    write: (f, t) => {
      files[f] = t;
    },
  };
}

describe("an answers file written before a newer release", () => {
  it("names the questions that are new, with the command that asks them", () => {
    // An install part way through takes a newer release and meets its own answers file. Reporting only the first
    // issue reads as "this is not a set of answers", which is untrue and sends somebody to edit JSON by hand — a
    // real install did exactly that. Nothing is defaulted: each of these is a decision nobody can make for them.
    const older = { ...GOOD } as Record<string, unknown>;
    // section 3: consoleProvider became a default, so the questions taken away here are two of the three still asked.
    delete older.firstOperatorEmail;
    delete older.stateRetentionDays;
    const io = memoryIo({ [answersPath("/j")]: JSON.stringify(older) });
    const read = readAnswers("/j", io);

    expect(read.ok).toBe(false);
    const message = !read.ok && read.reason === "invalid" ? read.message : "";
    expect(message).toContain("written before this release asked 2 more questions");
    expect(message).toContain("--first-operator-email");
    expect(message).toContain("--state-retention-days");
    // The question itself, not just the flag: a flag with no sentence is another thing to go and look up.
    expect(message).toContain("1 to 36,500 days under Object Lock");
    expect(message).toContain("Existing retention dates cannot be shortened");
    expect(message).toContain("$0.02 for 30 days or $0.30 for 400 days");
    expect(message).toContain("Signed records have a separate ten-year lock");
    // And it does not claim the file is broken.
    expect(message).not.toContain("is not a set of answers");
  });

  it("still says plainly when a value is simply wrong", () => {
    const wrong = { ...GOOD, zone: "NOT VALID" };
    const io = memoryIo({ [answersPath("/j")]: JSON.stringify(wrong) });
    const read = readAnswers("/j", io);
    expect(read.ok).toBe(false);
    expect(!read.ok && read.reason === "invalid" ? read.message : "").toContain("is not a set of answers: zone");
  });
});

describe("the questions an act needs answered", () => {
  it("round-trips through the journal directory, and is re-readable on a later run", () => {
    const io = memoryIo();
    writeAnswers("/journal", Answers.parse(GOOD), io);
    expect(Object.keys(io.files)).toEqual([answersPath("/journal")]);
    const read = readAnswers("/journal", io);
    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(read.answers.cluster).toBe("demo-cluster");
    expect(answerLines(read.answers).join("\n")).toContain("demo-cluster");
  });

  it("preserves the requested hosting and explains the missing terminal", () => {
    const lines = missingAnswerLines(undefined, { hosting: "eks", terminal: false });
    expect(lines.slice(0, 2)).toEqual([
      "Warden has no answers for this install yet.",
      "This command has no terminal to ask for setup answers.",
    ]);
    // The command that just stopped cannot ask without a terminal, so it is not named again. The example saves the
    // answers and never names setup go, which refuses on EKS until setup eks-access has run.
    const next = lines.slice(lines.lastIndexOf("Next:"));
    expect(next).toEqual([
      "Next:",
      "  Run the same command in a terminal to be asked, or save your answers without one.",
      "  Example only. Replace the Region, domain, email, retention and scope.",
      "  warden setup answers --hosting eks --region us-east-1 --zone security.example.com --first-operator-email owner@example.com --state-retention-days 30 --watch-scope this-account",
      "  Setup finds the cluster when the Region has one, and the DNS zone in Route 53. Add --cluster to choose one.",
    ]);
    expect(lines.join("\n")).not.toMatch(/setup go|^ {2}warden setup --hosting eks$/m);
    // With a terminal the same command asks, so it stays the next step.
    expect(missingAnswerLines(undefined, { hosting: "eks", terminal: true }).slice(-2)).toEqual([
      "Next:",
      "  warden setup --hosting eks",
    ]);
  });

  it("keeps the caller's profile, Region and release on the example without a terminal", () => {
    const parsed = parseArgs(["setup", "--hosting", "eks", "--region", "eu-west-1"]);
    if ("error" in parsed) throw new Error(parsed.error);
    const lines = missingAnswerLinesFor({ isTTY: false, launcherTrust: undefined } as unknown as SetupDeps, {
      ...parsed,
      to: "v1.2.3",
      sourceProfile: "buyer-admin",
    });
    const example = lines.find((line) => line.includes(" setup answers "));
    expect(example).toBe(
      `  warden --profile=buyer-admin --root-sha256=${BUILT_IN_ROOT_SHA256} setup answers --to v1.2.3 --hosting eks --region eu-west-1 --zone security.example.com --first-operator-email owner@example.com --state-retention-days 30 --watch-scope this-account`,
    );
    // The example is one physical row at any width: a wrapped copy without continuations cannot be pasted.
    for (const width of [20, 80, 100]) expect(wrapLines(lines, width)).toContain(example);
    // With a terminal, the first-run command keeps the profile too.
    const asked = missingAnswerLinesFor({ isTTY: true, launcherTrust: undefined } as unknown as SetupDeps, {
      ...parsed,
      to: "v1.2.3",
      sourceProfile: "buyer-admin",
    });
    expect(asked.at(-1)).toBe(
      `  warden --profile=buyer-admin --root-sha256=${BUILT_IN_ROOT_SHA256} setup --to v1.2.3 --hosting eks`,
    );
  });

  it("keeps deployment recovery on the original route instead of offering bare setup", () => {
    const parsed = parseArgs(["setup", "go"]);
    if ("error" in parsed) throw new Error(parsed.error);
    const output = answerRecoveryLines(missingAnswerLines(), { ...parsed, placementOnly: true }, 80);
    expect(output).toContain("rerun the same deployment command");
    expect(output).not.toContain("Next:");
    expect(output).not.toMatch(/^ +warden setup$/m);
  });

  it("says a first run has answered nothing, and asks every question by name", () => {
    const read = readAnswers("/journal", memoryIo());
    expect(read.ok).toBe(false);
    if (read.ok) return;
    expect(read.reason).toBe("absent");
    // section 3: a first run is asked three things, by name; the rest is confirmed or found.
    expect(missingAnswerLines().slice(-2)).toEqual(["Next:", "  warden setup"]);
    const asked = missingAnswerLines().join("\n");
    for (const key of ASKED_KEYS) expect(asked, key).toContain(flagFor(key));
  });

  it("refuses a file that is not JSON and one that is the wrong shape, naming where", () => {
    const broken = readAnswers("/journal", memoryIo({ [answersPath("/journal")]: "{" }));
    expect(broken.ok).toBe(false);
    if (!broken.ok && broken.reason !== "absent") expect(broken.message).toContain("is not JSON");
    const wrong = readAnswers(
      "/journal",
      memoryIo({ [answersPath("/journal")]: JSON.stringify({ ...GOOD, region: "nowhere" }) }),
    );
    expect(wrong.ok).toBe(false);
    if (!wrong.ok && wrong.reason !== "absent") expect(wrong.message).toContain("region");
  });

  it("refuses a field it does not ask about, so a stray key cannot ride along", () => {
    const extra = readAnswers(
      "/journal",
      memoryIo({ [answersPath("/journal")]: JSON.stringify({ ...GOOD, awsSecretAccessKey: "x" }) }),
    );
    expect(extra.ok).toBe(false);
  });

  it("changes one answer at a time, and validates the whole set rather than the field alone", () => {
    const answers = Answers.parse(GOOD);
    const ok = setAnswer(answers, "zone", "wardensec.example.org");
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.answers.zone).toBe("wardensec.example.org");
    const bad = setAnswer(answers, "zone", "Not A Zone");
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.message).toContain("Nothing was changed");
    const unknown = setAnswer(answers, "secret", "x");
    expect(unknown.ok).toBe(false);
    if (!unknown.ok) expect(unknown.message).toContain("is not a question Warden asks");
  });

  it("asks every question in words, with no question left without one", () => {
    for (const key of ANSWER_KEYS) {
      expect(ANSWER_QUESTIONS[key], key).toBeDefined();
      expect(ANSWER_QUESTIONS[key].length, key).toBeGreaterThan(20);
    }
  });

  it("has no field a credential could live in", () => {
    // The schema is the enforcement, not a habit: every key is named, every value is shape-checked, and a NoEcho
    // parameter is typed for one act at the command line and never written here.
    expect(ANSWER_KEYS).not.toContain("externalId");
    for (const key of ANSWER_KEYS) expect(key.toLowerCase()).not.toMatch(/secret|token|key|password/);
  });
});

describe("no instance id and no environment to type", () => {
  // One install per estate: no template takes an InstanceId or an Environment, every stack name is fixed, and the one
  // id that must differ between installs is drawn by setup, never typed. So there is no question for either, and an
  // answers file that still carries one is refused whole rather than half-read.
  const ROOT = fileURLToPath(new URL("../../", import.meta.url));
  const TEMPLATES = ["wardensec-address.yaml", "wardensec-edge.yaml", "wardensec-hub.yaml"];

  it("is handed to no template", () => {
    for (const file of TEMPLATES) {
      const text = readFileSync(`${ROOT}infra/cloudformation/${file}`, "utf8");
      // A parameter sits two spaces in; a function's own Environment block sits deeper and is not one.
      expect(/^ {2}InstanceId:/m.test(text), file).toBe(false);
      expect(/^ {2}Environment:/m.test(text), file).toBe(false);
    }
  });

  it("is asked by no question, and a file that still answers one is refused by name", () => {
    expect(ANSWER_KEYS).not.toContain("instance");
    expect(ANSWER_KEYS).not.toContain("environment");
    expect(missingAnswerLines().join("\n")).not.toMatch(/--instance|--environment/);
    for (const stale of [{ instance: "wardensec" }, { environment: "dev" }]) {
      const read = readAnswers("/j", memoryIo({ [answersPath("/j")]: JSON.stringify({ ...GOOD, ...stale }) }));
      expect(read.ok).toBe(false);
      expect(!read.ok && read.reason === "invalid" ? read.message : "").toContain(Object.keys(stale)[0] as string);
    }
  });
});

// The wizard asks where notices go, beside the pager address. It is alarm mail like the pager, a keeper parameter
// signed at genesis; an answers file written before it keeps working. The notice address is never the owner address,
// so it is empty unless you choose another (the owner subscription already receives every notice).
describe("the notice address", () => {
  const parsed = Answers.parse(GOOD);

  it("is empty by default, and an older answers file still reads", () => {
    expect(parsed.noticeEmail).toBeUndefined();
    expect(noticeEmailOf(parsed)).toBe("");
    const io = memoryIo({ [answersPath("/j")]: JSON.stringify(GOOD) });
    const read = readAnswers("/j", io);
    expect(read.ok && noticeEmailOf(read.answers)).toBe("");
  });

  it("is empty when the choice is the owner address, in any case", () => {
    const same = setAnswer(parsed, "noticeEmail", "You@Example.com", { expert: true });
    expect(same.ok && noticeEmailOf(same.answers)).toBe("");
  });

  it("is a default, and says what it defaults to", () => {
    expect(OPTIONAL_ANSWER_QUESTIONS.noticeEmail).toContain("Your e-mail already receives every notice");
    expect(answerLines(parsed).join("\n")).toMatch(
      /noticeEmail\s+none \(the owner address already receives every notice\)/,
    );
  });

  it("takes an address of its own, and only an address", () => {
    const set = setAnswer(parsed, "noticeEmail", "notices@example.com", { expert: true });
    expect(set.ok && noticeEmailOf(set.answers)).toBe("notices@example.com");
    expect(setAnswer(parsed, "noticeEmail", "not an address", { expert: true }).ok).toBe(false);
  });
});

// Setup asks three things. The region and the cluster are confirmed, where DNS lives is found, the alarm and notice
// addresses default to your e-mail, and the release, its bucket and a repository are no answers at all.
describe("setup asks four things", () => {
  const V2 = {
    v: 2,
    region: "eu-central-1",
    zone: "wardensec.example.com",
    cluster: "demo-cluster",
    whereDnsLives: "elsewhere",
    firstOperatorEmail: "you@example.com",
    stateRetentionDays: "30",
    watchScope: "this-account",
  };

  it("asks Watch scope, the console name, your e-mail and the retention days", () => {
    expect([...ASKED_KEYS]).toEqual(["watchScope", "zone", "firstOperatorEmail", "stateRetentionDays"]);
    expect([...CONFIRMED_KEYS]).toEqual(["region", "cluster"]);
    expect([...DISCOVERED_KEYS]).toEqual(["whereDnsLives"]);
    expect([...ANSWER_KEYS].sort()).toEqual([...ASKED_KEYS, ...CONFIRMED_KEYS, ...DISCOVERED_KEYS].sort());
    expect(Answers.safeParse(V2).success).toBe(true);
  });

  it("holds no release, release bucket, repository URL or Cloudflare provider", () => {
    for (const gone of DELETED_ANSWER_KEYS) {
      expect(ANSWER_KEYS as readonly string[]).not.toContain(gone);
      expect(EXPERT_KEYS as readonly string[]).not.toContain(gone);
      expect(Answers.safeParse({ ...V2, [gone]: "x" }).success, gone).toBe(false);
      const edit = setAnswer(Answers.parse(V2), gone, "x", { expert: true });
      expect(edit.ok).toBe(false);
      expect(!edit.ok && edit.message).toContain("no longer asked");
    }
    expect(Answers.safeParse({ ...V2, consoleProvider: "cloudflare-access" }).success).toBe(false);
  });

  it("normalizes email and zone edits before validating the combined answers", () => {
    const current = Answers.parse(V2);
    for (const [key, raw, want] of [
      ["zone", " New.Example.Com ", "new.example.com"],
      // Route 53 displays a zone with its root dot.
      ["zone", "new.example.com.", "new.example.com"],
      ["zone", " New.Example.Com. ", "new.example.com"],
      ["firstOperatorEmail", " You@Example.Com ", "you@example.com"],
    ] as const)
      expect(setAnswer(current, key, raw)).toMatchObject({ ok: true, answers: { [key]: want } });
  });

  it("drops one trailing dot from a zone and nothing more", () => {
    expect(normalizeAnswer("zone", "security.example.com.")).toBe("security.example.com");
    expect(normalizeAnswer("zone", "security.example.com")).toBe("security.example.com");
    const current = Answers.parse(V2);
    for (const raw of ["security.example.com..", ".security.example.com", "."])
      expect(setAnswer(current, "zone", raw).ok, raw).toBe(false);
    // The dot is part of the value elsewhere: an address prefix is refused without it.
    expect(normalizeAnswer("wardensecSourceAddressPrefix", "10.42.7.")).toBe("10.42.7.");
    expect(joinSetAnswers([["zone", "security.example.com."]], [], false)).toEqual({
      ok: true,
      given: [["zone", "security.example.com"]],
    });
  });

  it("keeps a malformed zone typed beside a valid one, so it is refused, and the last of two valid ones", () => {
    const good = "security.example.com";
    const zoneOf = (...zones: string[]) => {
      const joined = joinSetAnswers(
        [["region", "eu-central-1"]],
        zones.map((value) => ({ key: "zone", value })),
        false,
      );
      return joined.ok ? Object.fromEntries(joined.given).zone : joined.message;
    };
    const flagged = (...zones: string[]) => {
      const parsed = parseArgs(["setup", "answers", ...zones.flatMap((zone) => ["--zone", zone])]);
      return "error" in parsed ? parsed.error : parsed.answers.zone;
    };
    for (const zones of [
      [`${good}..`, good],
      [good, `${good}..`],
      [good, `${good}..`, good],
    ]) {
      expect(zoneOf(...zones), zones.join(" ")).toBe(`${good}.`);
      expect(flagged(...zones), zones.join(" ")).toBe(`${good}..`);
    }
    expect(zoneOf("first.example.com.", good)).toBe(good);
    expect(flagged("first.example.com.", good)).toBe(good);
    // Only a zone is held back: another answer typed twice keeps its last value.
    const email = parseArgs(["setup", "answers", "--first-operator-email", "bad", "--first-operator-email", "a@b.co"]);
    expect("error" in email ? email.error : email.answers.firstOperatorEmail).toBe("a@b.co");
  });

  it("makes your e-mail the owner address and the default alarm address, and leaves the notice address empty", () => {
    const a = Answers.parse(V2);
    expect(ownerEmailOf(a)).toBe("you@example.com");
    expect(alertEmailOf(a)).toBe("you@example.com");
    // The notice address is never the owner address.
    expect(noticeEmailOf(a)).toBe("");
    expect(nodeGroupOf(a)).toBe("wardensec");
    expect(consoleProviderOf(a)).toBe("alb-cognito");
  });

  it("carries a version 1 file forward: the deleted answers dropped, the rest kept as your choices", () => {
    const read = readAnswers("/j", memoryIo({ [answersPath("/j")]: JSON.stringify(GOOD) }));
    expect(read.ok).toBe(true);
    if (!read.ok) return;
    expect(read.answers.v).toBe(2);
    expect(read.answers).not.toHaveProperty("releaseBucket");
    expect(read.answers).not.toHaveProperty("repositoryUrl");
    expect(read.answers.trailLogGroupName).toBe("/aws/cloudtrail/org");
    // A v1 file's own values for the defaults are the defaults here, so nothing is carried as a choice but what it
    // found by hand (the trail group and the prefix the operator typed then).
    expect(expertChoices(read.answers).map((c) => c.key)).toEqual([
      "trailLogGroupName",
      "wardensecSourceAddressPrefix",
    ]);
  });

  it("keeps defaults behind --expert and accepts an explicit DNS location", () => {
    const a = Answers.parse(V2);
    expect(setAnswer(a, "whereDnsLives", "route53-here").ok).toBe(true);
    for (const key of EXPERT_KEYS) {
      const plain = setAnswer(a, key, "x");
      expect(plain.ok, key).toBe(false);
      expect(!plain.ok && plain.message, key).toContain("--expert");
    }
    expect(setAnswer(a, "zone", "wardensec.example.org").ok).toBe(true);
    const node = setAnswer(a, "nodeGroupName", "sentinel", { expert: true });
    expect(node.ok && expertChoices(node.answers)).toEqual([{ key: "nodeGroupName", value: "sentinel" }]);
    expect(setAnswer(a, "nodeGroupName", "-bad", { expert: true }).ok).toBe(false);
    expect(setAnswer(a, "consoleProvider", "cloudflare-access", { expert: true }).ok).toBe(false);
    // The console is required at launch: off is refused with the reason, and a file holding it does not read.
    const off = setAnswer(a, "consoleProvider", "off", { expert: true });
    expect(off.ok).toBe(false);
    expect(!off.ok && off.message).toContain(CONSOLE_REQUIRED);
    expect(Answers.safeParse({ ...V2, consoleProvider: "off" }).success).toBe(false);
    expect(setAnswer(a, "wardensecSourceAddressPrefix", "10.42", { expert: true }).ok).toBe(false);
    // An address equal to your e-mail is the default, not a choice.
    const same = setAnswer(a, "alertEmail", "you@example.com", { expert: true });
    expect(same.ok && expertChoices(same.answers)).toEqual([]);
  });

  it("asks a first run for the four questions only", () => {
    const text = missingAnswerLines().join("\n");
    expect(text).toContain("--zone");
    expect(text).toContain("--first-operator-email");
    expect(text).toContain("--state-retention-days");
    expect(text).not.toMatch(/--release-bucket|--repository-url|--release |--alert-email|--node-group-name/);
  });
});

// One list says which answers only ECS takes; the EKS schema refuses exactly those, its refusal says so in words, and
// help marks each flag ECS only, so neither help nor a schema message advertises an answer EKS cannot use.
describe("answers only ECS hosting takes", () => {
  it("are exactly the answers the EKS schema refuses", () => {
    const never = (shape: unknown): boolean =>
      shape instanceof z.ZodNever || (shape instanceof z.ZodOptional && never(shape.unwrap()));
    const refused = Object.entries(EksAnswersV2.shape)
      .filter(([, shape]) => never(shape))
      .map(([key]) => key);
    expect(refused).toEqual([...ECS_ONLY_ANSWER_KEYS]);
  });

  it("are refused in words naming the security group, and marked ECS only in help", () => {
    for (const key of ECS_ONLY_ANSWER_KEYS) {
      expect(eksOnlyRefusal([key])).toContain(`${flagFor(key)} is for ECS hosting.`);
      if (key === "consoleIngressCidrs") expect(eksOnlyRefusal([key])).toContain("administrator-owned security group");
      expect(setupCommandHelp("answers")).toContain(`  ${flagFor(key)} (ECS only)`);
    }
    expect(eksOnlyRefusal(["signerIngressCidrs", "zone"])).toBeNull();
    expect(setupCommandHelp("answers")).toContain("  --signer-ingress-cidrs");
    expect(setupCommandHelp("answers").every((line) => line.length <= 80)).toBe(true);
  });
});
