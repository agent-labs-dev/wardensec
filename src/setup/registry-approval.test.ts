import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { buildCatalogue } from "../../tools/acts/index.js";
import { parseTemplate } from "../../tools/cfn.js";
import { PINNED, pinned } from "../../tools/pinned.js";
import { codeFromWords } from "../authority/setup-words.js";
import { LAUNCHER_COMMAND_OPTIONS, LAUNCHER_SETUP_VERBS } from "../cli/catalogue.js";
import { wrapLines } from "../cli/terminal.js";
import { usesDefaultEventBus } from "../footprint/plan-inventory.js";
import { BOOTSTRAP_WINDOW_MS } from "../gate/mode.js";
import { AWS_RETRY } from "../install/aws-call.js";
import { POD_IDENTITY_ADDON, STACK_NAMES } from "../install/contract.js";
import { openSetupLicense } from "../license/setup-carry.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { observeUpdate } from "./__fixtures__/observe-update.js";
import { SdkError } from "./__fixtures__/sdk.js";
import { answersPath } from "./answers.js";
import { APPROVED_PLAN_READS } from "./approved-reads.js";
import { goAccount, installedEcsStock, requestedStackName } from "./bootstrap/__fixtures__/go-account.js";
import { bootstrapChangeSetReceipts } from "./bootstrap/change-set-receipts.js";
import { BOOTSTRAP_STACKS } from "./bootstrap/door.js";
import { baseGenerationEvidence, deployRoleGeneration } from "./bootstrap/index.js";
import { setupDispatch } from "./dispatch.js";
import * as doh from "./doh.js";
import { edgeOverrideRefusal } from "./edge-overrides.js";
import { GO_RESUME_EXIT, SUMMARY_FILE_ONLY, SUMMARY_SHOWN } from "./go.js";
import { verifyJournal } from "./journal.js";
import * as networkReach from "./network/reach.js";
import { GO_RENEW_EXIT } from "./session-renew.js";
import { templateParameterDefaults, templateResources } from "./template-intent.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// Every goAccount builds the acts catalogue; the first build pays seconds of deploy-policy generation. Pay it at
// import so it never lands inside a test's timeout (tools/acts/index.ts builds once per process).
buildCatalogue({ release: "v1.4.2" });

it("retains the current DNS mock if an earlier setup fixture finishes late", () => {
  const make = () => goAccount(false, false, undefined, "ecs", [], { dns: "route53-here" });
  const older = make();
  const current = make();
  try {
    older.restore();
    expect(vi.isMockFunction(doh.publicDnsFrom)).toBe(true);
    expect(vi.isMockFunction(doh.rowsPublicDns)).toBe(true);
  } finally {
    current.restore();
  }
});

const ACCOUNT = "111122223333";

function checkPlanParameters(text: string, hosting: "eks" | "ecs") {
  const plan = text.split("THE WHOLE PLAN")[1] ?? "";
  const expected = new Map<string, string[]>([
    [
      "A02",
      [
        "wardensec-base",
        "wardensec-base-sign-in",
        "wardensec-boundaries",
        "wardensec-base-deploy",
        "wardensec-release",
        "wardensec-gate",
      ],
    ],
    ["A06c", ["wardensec-base", "wardensec-gate"]],
    [hosting === "ecs" ? "A11e close" : "A11 close", ["wardensec-gate"]],
  ]);
  const acts = [...plan.matchAll(/^ {2}(A[0-9]+[bce]?(?: close)?) {2}(.+)$/gm)];
  const checked: string[] = [];
  for (const [i, match] of acts.entries()) {
    const id = match[1] ?? "";
    const stack = /\(stack ([\w-]+) in /.exec(match[2] ?? "")?.[1];
    const stacks = expected.get(id) ?? (stack ? [stack] : []);
    const body = plan.slice(match.index, acts[i + 1]?.index);
    const values = [...body.matchAll(/^ {7}(\S(?:.*?\S)?) +(?:=|<-)(?: +\S|\n +\S)/gm)].map((m) => m[1] ?? "");
    for (const target of stacks) {
      const names =
        stacks.length > 1
          ? values.filter((n) => n.startsWith(`${target} `)).map((n) => n.slice(target.length + 1))
          : values.filter((n) => !id.endsWith(" close") || /^[A-Z]/.test(n));
      const physical = target === "wardensec-base-deploy" && hosting === "ecs" ? `${target}-ecs` : target;
      const template = parseTemplate(readFileSync(`infra/cloudformation/${physical}.yaml`, "utf8"));
      expect(names.sort(), `${id} ${target}`).toEqual(Object.keys(template.Parameters ?? {}).sort());
      checked.push(id);
    }
    if (id === "A06") expect(body).toMatch(new RegExp(`Hosting + = ${hosting}$`, "m"));
    if (id === "A10")
      expect(body).toMatch(new RegExp(`ClusterName + = ${hosting === "ecs" ? "wardensec" : "demo-cluster"}$`, "m"));
  }
  expect([...new Set(checked)]).toEqual([
    "A02",
    hosting === "ecs" ? "A05e" : "A05",
    "A06",
    "A06c",
    "A07",
    "A08",
    "A10",
    "A10b",
    ...(hosting === "ecs" ? ["A11e", "A11e close"] : ["A11 close"]),
  ]);
}

it("continues independent acts while pager is pending and stops only on mismatch", async () => {
  const h = goAccount(false);
  try {
    const drawn = await h.run({ tty: true });
    const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
    assert(sha);
    h.awaitConfirmation("wardensec-pager");
    const first = await h.run({ sha });
    expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
    expect(first.text).not.toContain("ALERTS_UNCONFIRMED");

    // Standalone independent act (A03) also continues while wardensec-pager is pending.
    const review = await h.run({ step: "show", act: "A03", installer: true });
    const approved = /--plan-sha ([0-9a-f]{64})/.exec(review.text)?.[1];
    assert(approved);
    const standalone = await h.run({ step: "do", act: "A03", installer: true, sha: approved });
    expect(standalone.code, standalone.errors).toBe(0);
    expect(standalone.errors).not.toContain("ALERTS_UNCONFIRMED");
    expect(standalone.text).toContain("wardensec-pager: 0 confirmed email subscriptions, 1 awaiting confirmation.");
    expect(standalone.text).toContain("you@example.com");
    expect(standalone.text).toContain(`warden --root-sha256=${BUILT_IN_ROOT_SHA256} alerts confirm`);

    // Alerts checkpoint: approved setup go runs every independent act while still pending, then holds once before the
    // workload starts; no person at the mailbox within the bound ends it with one stop and the same-plan resume.
    const held = await h.run({ sha, installer: true });
    expect(held.code, held.errors).toBe(65);
    expect(held.asked).toEqual([]);
    const said = `${held.text}${held.errors}`;
    expect(said.match(/ALERTS_UNCONFIRMED/g)).toHaveLength(1);
    expect(said).toContain("Waiting for an AWS subscription mail before Warden starts");
    expect(said).toContain("wardensec-pager: 0 confirmed email subscriptions, 1 awaiting confirmation.");
    expect(said).toContain("you@example.com");
    expect(said).toContain(`warden --root-sha256=${BUILT_IN_ROOT_SHA256} alerts confirm --url-file <file>`);
    expect(said).toContain(`--plan-sha ${sha}`);
    expect(said).not.toContain(". Then rerun");
    for (const line of wrapLines(said.split("\n"), 80)) {
      expect(line).not.toMatch(/^\s*[.,:]/);
    }
    expect(h.changed.has(STACK_NAMES.hub)).toBe(true);

    // Once the mail is confirmed, the same approved plan finishes with no second approval.
    h.awaitConfirmation(null);
    const resumed = await h.run({ sha, installer: true });
    expect(resumed.code, resumed.errors).toBe(0);
    expect(resumed.asked).toEqual([]);
    expect(`${resumed.text}${resumed.errors}`).not.toContain("ALERTS_UNCONFIRMED");
  } finally {
    h.restore();
  }
});

it.each([
  ["wardensec-notice", "case 1"],
  ["wardensec-pager-global", "case 2"],
] as const)(
  "%s %s continues independent acts on pending with closing readback, and stops on confirmed recipient mismatch",
  async (topic, _id) => {
    const h = goAccount(false);
    try {
      const drawn = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
      assert(sha);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      h.awaitConfirmation(topic);
      // Every independent act runs while the mail is pending; the run holds once, before the workload starts.
      const pending = await h.run({ sha, installer: true });
      expect(pending.code, pending.errors).toBe(65);
      expect(pending.asked).toEqual([]);
      const said = `${pending.text}${pending.errors}`;
      expect(said.match(/ALERTS_UNCONFIRMED/g)).toHaveLength(1);
      expect(said).toContain(`${topic}: 0 confirmed email subscriptions, 1 awaiting confirmation.`);
      expect(said).toContain("you@example.com");
      expect(said).toContain(`warden --root-sha256=${BUILT_IN_ROOT_SHA256} alerts confirm --url-file <file>`);
      expect(h.changed.has(STACK_NAMES.edge)).toBe(true);

      // A confirmed recipient mismatch still stops standalone acts before changing further stacks.
      h.awaitConfirmation(null);
      h.mismatchConfirmation(topic);
      const act = topic === "wardensec-notice" ? "A06c" : "A08";
      const review = await h.run({ step: "show", act, installer: true });
      const approved = /--plan-sha ([0-9a-f]{64})/.exec(review.text)?.[1];
      assert(approved);
      const applied = [...h.applied];
      const standalone = await h.run({ step: "do", act, installer: true, sha: approved });
      expect(standalone.code).toBe(65);
      expect(standalone.errors).toContain("ALERTS_UNCONFIRMED");
      expect(standalone.errors).toContain("mismatch");
      expect(h.applied).toEqual(applied);
    } finally {
      h.restore();
    }
  },
);

it("recovers transient alert read failures inside setup go and continues on exhausted read_failed without confirm-mail text", async () => {
  const h = goAccount(false);
  try {
    const drawn = await h.run({ tty: true });
    const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
    assert(sha);
    let pagerCalls = 0;
    h.setSubscriptions((input) => {
      const arn = String(input.TopicArn);
      if (arn.endsWith(":wardensec-pager")) {
        pagerCalls += 1;
        if (pagerCalls === 1) throw new SdkError("Throttling", 429);
      }
      if (arn.endsWith(":wardensec-notice")) {
        throw new SdkError("ServiceUnavailable", 503);
      }
      return {
        Subscriptions: [
          {
            Protocol: "email",
            Endpoint: "you@example.com",
            SubscriptionArn: `${arn}:11111111-1111-4111-8111-111111111111`,
          },
        ],
      };
    });
    const first = await h.run({ sha });
    expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
    expect(pagerCalls).toBeGreaterThanOrEqual(2);

    // An unread route is never a confirmed one: the run reads it again at the checkpoint, never asks for mail,
    // and stops once at the bound with the route's exact status and the same-plan resume.
    const rest = await h.run({ sha, installer: true });
    expect(rest.code, rest.errors).toBe(65);
    const said = `${rest.text}${rest.errors}`.replace(/\s+/g, " ");
    expect(said).toContain("wardensec-pager: 1 confirmed email subscription, 0 awaiting confirmation.");
    expect(said).toContain("wardensec-notice (eu-central-1): subscription read failed (temporary, ServiceUnavailable");
    expect(said).toContain("AWS did not answer for wardensec-notice; setup reads it again before Warden starts");
    expect(said).toContain(`--plan-sha ${sha}`);
    expect(said).not.toContain("alerts confirm");
    expect(said).not.toContain("Paste the links");
  } finally {
    h.restore();
  }
});

it("early ECS A03 continues on pending, recovers transient read failure retaining approval, reports read_failed without confirm-mail, and blocks mismatch", async () => {
  // 1. Pending pager continues with zero repeat approvals and prints destination + confirm command once at close.
  const pending = installedEcsStock();
  expect(await pending.run("show", "--step", "A03")).toBe(0);
  const sha = /Plan SHA-256 ([0-9a-f]{64})/.exec(pending.text())?.[1];
  assert(sha);
  pending.setSubscriptions(() => ({
    Subscriptions: [{ Protocol: "email", Endpoint: "operator@example.com", SubscriptionArn: "PendingConfirmation" }],
  }));
  expect(await pending.run("do", "--step", "A03", "--plan-sha", sha, "--yes")).toBe(0);
  expect(pending.text()).toContain("Release and image stock verified.");
  expect(pending.text()).toContain("wardensec-pager: 0 confirmed email subscriptions, 1 awaiting confirmation.");
  expect(pending.text()).toContain("operator@example.com");
  expect(pending.text()).toContain("alerts confirm");
  expect(pending.text()).not.toContain("ALERTS_UNCONFIRMED");

  // 2. Transient Throttling/503 recovers inside the same run with the prior approval retained.
  const transient = installedEcsStock();
  expect(await transient.run("show", "--step", "A03")).toBe(0);
  const transientSha = /Plan SHA-256 ([0-9a-f]{64})/.exec(transient.text())?.[1];
  assert(transientSha);
  let tries = 0;
  transient.setSubscriptions((input) => {
    tries += 1;
    if (tries < 3) throw new SdkError("ServiceUnavailable", 503);
    return {
      Subscriptions: [
        {
          Protocol: "email",
          Endpoint: "operator@example.com",
          SubscriptionArn: `${String(input.TopicArn)}:11111111-1111-4111-8111-111111111111`,
        },
      ],
    };
  });
  expect(await transient.run("do", "--step", "A03", "--plan-sha", transientSha, "--yes")).toBe(0);
  expect(tries).toBe(3);
  expect(transient.text()).toContain("Release and image stock verified.");
  expect(transient.text()).not.toContain("ALERTS_UNCONFIRMED");

  // 3. Exhausted read_failed continues stocking and prints retry command (never confirm-mail).
  const failed = installedEcsStock();
  expect(await failed.run("show", "--step", "A03")).toBe(0);
  const failedSha = /Plan SHA-256 ([0-9a-f]{64})/.exec(failed.text())?.[1];
  assert(failedSha);
  failed.setSubscriptions(() => {
    throw new SdkError("ServiceUnavailable", 503);
  });
  expect(await failed.run("do", "--step", "A03", "--plan-sha", failedSha, "--yes")).toBe(0);
  expect(failed.text()).toContain("Release and image stock verified.");
  expect(failed.text()).toContain("subscription read failed (temporary, ServiceUnavailable");
  expect(failed.text()).not.toContain("alerts confirm");
  expect(failed.text()).not.toContain("Paste the links");

  // 4. Confirmed recipient mismatch still refuses before writing stock.
  const mismatch = installedEcsStock();
  expect(await mismatch.run("show", "--step", "A03")).toBe(0);
  const mismatchSha = /Plan SHA-256 ([0-9a-f]{64})/.exec(mismatch.text())?.[1];
  assert(mismatchSha);
  mismatch.setSubscriptions((input) => ({
    Subscriptions: [
      {
        Protocol: "email",
        Endpoint: "other@example.com",
        SubscriptionArn: `${String(input.TopicArn)}:11111111-1111-4111-8111-111111111111`,
      },
    ],
  }));
  expect(await mismatch.run("do", "--step", "A03", "--plan-sha", mismatchSha, "--yes")).toBe(65);
  expect(mismatch.text()).toContain("ALERTS_UNCONFIRMED");
  expect(mismatch.ecr.objects.size).toBe(0);
});

it("names what stands after a required hub parameter stops the approved ECS walk", async () => {
  const h = goAccount(false);
  try {
    const drawn = await h.run({ tty: true });
    const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
    assert(sha);
    expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
    h.requireHubParameter();
    const rest = await h.run({ sha, installer: true });
    expect(rest.code).toBe(65);
    expect(rest.errors).toContain("RequiredByRelease");
    expect(rest.errors).toContain("This step submitted nothing.");
    expect(rest.errors).toContain("Earlier steps that remain in place:");
    expect(rest.errors).not.toContain("remain in place: none");
    expect(rest.errors).not.toContain("warden uninstall");
    expect(rest.errors).toMatch(pinned("setup go"));
    const path = join(h.root, `run-${sha.slice(0, 24)}.log`);
    expect(rest.errors).toContain(`Run log: ${path}`);
    const entry = readFileSync(path, "utf8")
      .split("\n")
      .find((line) => line.startsWith('{"kind":"warden.stop"'));
    expect(JSON.parse(entry ?? "{}")).toMatchObject({
      exit: 65,
      logPath: path,
      account: { stacks: expect.any(Array) },
    });
    expect(h.changed.has(STACK_NAMES.hub)).toBe(false);
  } finally {
    h.restore();
  }
});
describe("parameters shown for approval", () => {
  it.each(["ecs"] as const)(
    "names every parameter of the shipped %s stacks before and after bootstrap",
    async (hosting) => {
      const h = goAccount(false, false, undefined, hosting);
      try {
        const drawn = await h.run({ tty: true });
        expect(drawn.code, drawn.errors).toBe(0);
        checkPlanParameters(drawn.text, hosting);
        const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        const resumed = await h.run({ installer: true });
        expect(resumed.code, resumed.errors).toBe(0);
        checkPlanParameters(resumed.text, hosting);
        expect(resumed.text).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
      } finally {
        h.restore();
      }
    },
  );
});
// Setup words are delivered only to the private words file, never to stdout.
const setupWordsOf = (root: string): string => {
  const names = readdirSync(root).filter((n) => n.startsWith("setup-words-"));
  expect(names).toHaveLength(1);
  const path = join(root, names[0] as string);
  expect(statSync(path).mode & 0o777).toBe(0o600);
  const words = /These are your 27 setup words\. Warden keeps them only in this file\.\n(.+)\n/.exec(
    readFileSync(path, "utf8"),
  )?.[1];
  assert(words);
  return words;
};

it.each(["192.0.2.999/24", "0.0.0.0/0", "192.0.2.1/24", "192.0.2.0/24,192.0.2.0/24"])(
  "refuses invalid signing ranges during setup preflight (%j)",
  async (value) => {
    const h = goAccount(false);
    try {
      const result = await h.run({ tty: true, parameters: ["--parameter", `SignerIngressCidrs=${value}`] });
      expect(result.code).toBe(65);
      expect(result.errors).toContain("CONSOLE_ADMISSION_INVALID");
      expect(result.errors).toContain("SignerIngressCidrs");
      expect(result.text).not.toContain("Approve: type");
      expect(h.estate.stacks.size).toBe(0);
      expect(h.changed.size).toBe(0);
    } finally {
      h.restore();
    }
  },
);

it("refuses console ranges on EKS during setup preflight", async () => {
  const h = goAccount(false, false, undefined, "eks", [], { dns: "route53-here", admittedEks: true });
  try {
    const result = await h.run({ tty: true, parameters: ["--parameter", "ConsoleIngressCidrs=192.0.2.0/24"] });
    expect(result.code).toBe(65);
    expect(result.errors).toContain("CONSOLE_ADMISSION_INVALID");
    expect(result.errors).toContain("administrator's load balancer security group on EKS");
    expect(result.text).not.toContain("Approve: type");
    expect(h.estate.stacks.size).toBe(0);
    expect(h.changed.size).toBe(0);
  } finally {
    h.restore();
  }
});

it("carries live restricted edge admission into a fresh protected plan without saved answers", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
  try {
    const parameters = [
      "--parameter",
      "ConsoleIngressCidrs=192.0.2.0/24",
      "--parameter",
      "SignerIngressCidrs=198.51.100.0/24",
    ];
    const first = await h.run({ view: "full", parameters });
    expect(first.code, first.errors).toBe(0);
    const sha = /^ {2}plan sha256 ([0-9a-f]{64})$/m.exec(first.text)?.[1];
    assert(sha);
    expect((await h.run({ sha, parameters })).code).toBe(GO_RESUME_EXIT);
    const walked = await h.run({ sha, installer: true, approvedBootstrap: true, view: "compact", parameters });
    expect(walked.code, walked.errors).toBe(0);
    expect(h.estate.stacks.get(STACK_NAMES.edge)?.parameters.ConsoleIngressCidrs).toBe("192.0.2.0/24");
    expect(h.estate.stacks.get(STACK_NAMES.edge)?.parameters.SignerIngressCidrs).toBe("198.51.100.0/24");

    for (const name of readdirSync(h.root)) {
      if (/^(?:go-|plan-|run-|journal|setup-words-)/.test(name)) {
        rmSync(join(h.root, name), { force: true, recursive: true });
      }
    }

    const runtime = h.estate.stackIdOf(STACK_NAMES.runtime);
    const runtimePages = () =>
      h.estate.aws.calls.filter(({ action, input }) => action === "ListStackResources" && input.StackName === runtime);
    // The scoped installer never borrows bootstrap access. The fresh administrator plan can read the whole stack.
    expect(runtimePages()).toHaveLength(0);
    const fresh = await h.run({ view: "full" });
    expect(fresh.code, fresh.errors).toBe(0);
    expect(runtimePages()).toHaveLength(1);
    expect(fresh.text).toContain("The console admits 192.0.2.0/24");
    expect(fresh.text).toContain("The signing page also requires a source address in 198.51.100.0/24");
    expect(fresh.text).not.toContain("open to the internet");
    const a10 = await h.run({ step: "show", act: "A10", parameters: ["--long"] });
    expect(a10.code, a10.errors).toBe(0);
    expect(a10.text).toMatch(/ConsoleIngressCidrs\s+192\.0\.2\.0\/24/);
    expect(a10.text).toMatch(/SignerIngressCidrs\s+198\.51\.100\.0\/24/);
    expect(a10.text).not.toMatch(/ConsoleIngressCidrs\s+0\.0\.0\.0\/0/);
  } finally {
    h.restore();
  }
  // Under load this took 10.3 s. It completes the protected walk and replans after clearing its saved plan files.
}, 35_000);

describe("compact setup go", () => {
  const runId = "1a".repeat(12);

  it("shows the ECS bootstrap deploy role once in the long step review", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true });
    try {
      const result = await h.run({ step: "show", act: "A02", parameters: ["--long"] });
      expect(result.code, result.errors).toBe(0);
      const shown = result.text.replace(/\s+/g, " ");
      expect(shown.match(/as Wardensec-Deploy inside a deploy window/g)?.length ?? 0).toBeLessThanOrEqual(1);
    } finally {
      h.restore();
    }
  });

  it("shows the network check once across a resume before the console endpoint", async () => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true, wholeWalk: true });
    try {
      const approval = await h.run({ view: "full" });
      expect(approval.code, approval.errors).toBe(0);
      const sha = /^ {2}plan sha256 ([0-9a-f]{64})$/m.exec(approval.text)?.[1];
      assert(sha);
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const interrupted = await h.run({
        sha,
        installer: true,
        approvedBootstrap: true,
        view: "compact",
        interruptOn: "Look for “Warden console: your first sign-in”",
      });
      expect(interrupted.interrupted).toBe(true);
      const message = "Build the network  applied in";
      expect(interrupted.text).toContain(message);
      const resumed = await h.run({ sha, installer: true, approvedBootstrap: true, view: "compact" });
      expect(resumed.code, resumed.errors).toBe(0);
      expect(resumed.text).not.toContain(message);
      expect(interrupted.text + resumed.text).not.toContain("R9 verification deferred");
    } finally {
      h.restore();
    }
  });

  it("requires a full hash off the terminal, carries approval and names the first invitation", async () => {
    const h = goAccount(false);
    try {
      const shown = await h.run({ tty: true, view: "compact" });
      expect(shown.code, shown.errors).toBe(0);
      const id = /^Approve: type ([0-9a-f]{8}) $/.exec(shown.asked.at(-1) ?? "")?.[1];
      assert(id);
      const planPath = join(h.root, `plan-${id}.txt`);
      const file = readFileSync(planPath, "utf8");
      expect(statSync(planPath).mode & 0o777).toBe(0o600);
      const detail = file.split("\n").filter((line) => line.trim() !== "");
      const duplicate = detail.filter((line, i) => detail.indexOf(line) < i);
      expect(duplicate).toEqual([]);
      expect(file).not.toMatch(/approve it|--plan-sha/);
      expect(shown.text).toMatch(/12 steps · one approval\. Allow about (?:\d+ h )?\d+ min/);
      // Declining at the compact approval prompt leaves no words committed so a rerun can carry a licence.
      expect(shown.text).not.toContain("Your setup words are saved privately");
      expect(readdirSync(h.root).filter((n) => n.startsWith("setup-words-"))).toEqual([]);
      expect(shown.text).toContain("Remove Warden later: `warden uninstall`");
      expect(shown.text).toContain(`Full plan: ${planPath}`);
      expect(shown.text).toContain("Plan left unapproved. Nothing was applied.");
      expect(shown.text).not.toMatch(/--plan-sha|THE WHOLE PLAN|\(empty\)|keep the value read from this stack/);
      expect(shown.text.split("AWS account ")[1]?.trim().split("\n").length).toBeLessThanOrEqual(60);
      const summary = shown.text.slice(
        shown.text.indexOf("Approve the Warden install"),
        shown.text.indexOf("Plan left unapproved."),
      );
      expect(summary).toMatch(/What cannot be undone[\s\S]+Approve: type/);
      expect(summary).toMatch(/Cost · about \$[\d.,]+ a month plus usage/);
      expect(summary).toContain("Kept after warden uninstall");
      expect(summary.trim().split("\n").length).toBeLessThanOrEqual(50);
      expect(h.changed.size).toBe(0);

      // The full view prints --plan-sha and commits the setup words privately once, never leaking them to stdout.
      const full = await h.run({ view: "full" });
      expect(full.code, full.errors).toBe(0);
      expect(full.text).toContain("Your setup words are saved privately at ");
      expect(full.text.match(/Your setup words are saved privately/g)).toHaveLength(1);
      const wordsFile = readFileSync(
        join(h.root, readdirSync(h.root).find((n) => n.startsWith("setup-words-")) as string),
        "utf8",
      );
      expect(wordsFile).toMatch(
        /^These are your 27 setup words\. Warden keeps them only in this file\.\n([a-z]+ ){26}[a-z]+\nPaste the line above at https:\/\/console\.wardensec\.example\.com when the console asks for your setup words, to make your first signature\. Keep this file private until then\.\nIf this file is lost or shared before the first signature, run `warden uninstall`, then start setup again\.\nThey are bound to you@example\.com, the address the first approver confirms with\./,
      );
      const drawnWords = setupWordsOf(h.root);
      expect(full.text).not.toContain(drawnWords);
      for (const word of drawnWords.split(" "))
        expect(full.text + full.errors).not.toMatch(new RegExp(`\\b${word}\\b`));
      expect(full.text).toContain("One code approves the whole plan.");
      expect(full.asked).toEqual([]);
      const sha = /plan sha256 ([0-9a-f]{64})/.exec(full.text)?.[1];
      assert(sha);
      expect(full.text).toContain(`--plan-sha ${sha}`);
      expect(readFileSync(join(h.root, `plan-${sha.slice(0, 8)}.txt`), "utf8")).not.toMatch(/--plan-sha|\bkeepers?\b/i);
      const approvedId = sha.slice(0, 8);
      expect((await h.run({ view: "compact", sha: approvedId })).code).toBe(65);
      expect(h.changed.size).toBe(0);

      // Reference files are disposable. The locally computed plan is the sole source of approval.
      const first = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        runId,
        beforeApproval: () => writeFileSync(planPath, "changed after review"),
      });
      expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
      expect(first.asked).toEqual([`Approve: type ${approvedId} `]);
      expect(readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim()).toBe(sha);
      const rest = await h.run({ view: "compact", sha, installer: true, runId });
      expect(rest.code, rest.errors).toBe(0);
      expect(rest.asked).toEqual([]);
      expect(first.text).toContain("Installing Warden: 12 steps.");
      const run = first.text.split("Installing Warden: 12 steps.")[1] + rest.text;
      expect(
        run
          .replace(/\r[^\n]*?(?=\r|\n)/g, "")
          .trim()
          .split("\n").length,
        run.replace(/\r[^\n]*?(?=\r|\n)/g, ""),
      ).toBeLessThanOrEqual(40);
      expect(run.match(/Run log:/g)).toHaveLength(1);
      expect(run).not.toContain("Resource creation Initiated");
      expect(run.match(/done in /g)).toHaveLength(8);
      expect(run.match(/applied in /g)).toHaveLength(4);
      expect(run.match(/Final checks for applied steps/g)).toHaveLength(1);
      // One label per step on the summary and in the run.
      expect(shown.text).toContain("Use existing console DNS");
      expect(run).toContain("Use existing console DNS  applied in");
      expect(run).toContain("1/12 Install permissions");
      expect(run).toContain("12/12 ");
      expect(run).toContain("Your 27 setup words are in");
      expect(run).toContain(
        join(h.root, readdirSync(h.root).find((name) => name.startsWith("setup-words-")) as string),
      );
      expect(run).not.toContain("Set up console DNS");
      expect(run).not.toMatch(/\bA\d\d\w?\b|GATE_|WHERE EACH VALUE CAME FROM|Type A11e/);
      expect(run).toContain("Open the console to finish: https://");
      const invitation = "Look for “Warden console: your first sign-in”, sent by Amazon Cognito.";
      const announced = run.indexOf(invitation);
      expect(announced).toBeGreaterThanOrEqual(0);
      expect(announced).toBeLessThan(run.indexOf("Open the console to finish: https://"));
      expect(run.match(/Look for “Warden console: your first sign-in”/g)).toHaveLength(2);
      // The closing lines a person acts on reach the screen, not only the log.
      expect(run).toContain("If the words were lost or shared, run `warden uninstall` before signing");
      expect(run).toContain("wardensec-pager-global: 1 confirmed email subscription, 0 awaiting confirmation.");
      expect(run).toContain(
        "If the console breaks, `warden refresh` mends it.\n`warden door reissue you@example.com` sends a new temporary password.\n",
      );
      const logPath = join(h.root, `run-${sha.slice(0, 24)}.log`);
      const log = readFileSync(logPath, "utf8");
      expect(statSync(logPath).mode & 0o777).toBe(0o600);
      expect(log).toContain("WHERE EACH VALUE CAME FROM");
      expect(log).toContain("Resource creation Initiated");
      expect(log).toContain(`Plan ${sha} approved. 12 steps.`);
      const disclosure = log.replace(/\s+/g, " ");
      expect(disclosure).toContain(
        "Your AWS session starts setup. CloudTrail records the caller, including the role used for delegated calls.",
      );
      expect(disclosure).toContain("Setup creates the install service and applier roles before the hub.");
      expect(disclosure).not.toMatch(/your name on every call|typing the id of the step first/);
      expect(log).toMatch(/\d+ of 12 steps are done/);
      expect(log).not.toMatch(/Type A11e|WRITTEN/);
      // The words drawn at the first prompt never reach the run log or the plan file.
      const drawn = setupWordsOf(h.root);
      expect(log).not.toContain(drawn);
      expect(file).not.toContain(drawn);
    } finally {
      h.restore();
    }
  });

  it.each(["ecs"] as const)("show or list every value for %s", async (hosting) => {
    const h = goAccount(false, false, undefined, hosting);
    try {
      const shown = await h.run({ tty: true, columns: 120, view: "compact" });
      expect(shown.code, shown.errors).toBe(0);
      const id = /^Approve: type ([0-9a-f]{8}) $/.exec(shown.asked.at(-1) ?? "")?.[1];
      assert(id);
      const beforeApproval = shown.text.split("Plan left unapproved.")[0]?.trimEnd().split("\n") ?? [];
      expect(beforeApproval.length + 1, beforeApproval.join("\n")).toBeLessThanOrEqual(50);
      expect(beforeApproval.findIndex((line) => line.startsWith("Approve: type")) + 1).toBeGreaterThan(0);
      expect(beforeApproval.findIndex((line) => line.startsWith("Approve: type")) + 1).toBeLessThanOrEqual(20);
      expect(beforeApproval.join("\n")).toMatch(/steps · one approval\. Allow about (?:\d+ h )?\d+ min/);
      expect(beforeApproval.join("\n")).toMatch(/(?:Cost ·|Watch costs) about/);
      const file = readFileSync(join(h.root, `plan-${id}.txt`), "utf8");
      const keys = [...file.matchAll(/^ {2}(A\d+[a-z]?(?: close)?) {2}(.+?)\s+= /gm)].map((m) => `${m[1]} ${m[2]}`);
      expect(keys.length).toBeGreaterThan(50);
      for (const key of keys) {
        expect(SUMMARY_SHOWN.has(key) || Object.hasOwn(SUMMARY_FILE_ONLY, key), key).toBe(true);
      }
      expect(shown.text).not.toContain("Also set");
      expect(shown.text).not.toContain(" <- ");
      expect(shown.text).toContain("What cannot be undone");
      expect(file.match(/^CANNOT BE UNDONE$/gm)).toHaveLength(1);
      expect(shown.text).not.toContain("Reference sizing for one account");
      expect(file.match(/Reference sizing for one account/g)).toHaveLength(1);
      expect(shown.text).toContain(hosting === "ecs" ? "Runs on ECS Fargate" : "Runs in EKS cluster demo-cluster.");
      expect(shown.text).toContain("First approver and alerts: you@example.com.");
    } finally {
      h.restore();
    }
  });

  it("runs the first ECS setup through the launcher's go loop: approved by the short id, carried by the run's hash", async () => {
    const h = goAccount(false);
    try {
      const first = await h.run({
        tty: true,
        firstRun: ["wardensec.example.com", "you@example.com"],
        approve: true,
        runId,
      });
      expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
      const words = setupWordsOf(h.root);
      expect(first.text).not.toContain(words);
      const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
      expect(sha).toMatch(/^[0-9a-f]{64}$/);
      // The launcher's next session is plain setup with the carried hash; it continues the same run and log.
      const rest = await h.run({ plain: true, sha, installer: true, runId });
      expect(rest.code, rest.errors).toBe(0);
      const transcript = first.text + rest.text + rest.errors;
      const digests = /^(?:Base|Sign-in firewall and branding|Boundaries): [0-9a-f]{64}$/gm;
      expect(new Set(transcript.match(digests)?.map((line) => line.split(":")[0]))).toEqual(
        new Set(["Base", "Sign-in firewall and branding", "Boundaries"]),
      );
      // The public root pin in a printed command is not the plan hash; the plan hash itself never appears.
      expect(transcript.replace(digests, "").replace(/--root-sha256=[0-9a-f]{64}/g, "")).not.toMatch(
        /--plan-sha|[0-9a-f]{64}/,
      );
      expect(rest.text).toContain("Open the console to finish: https://");
      const files = readdirSync(h.root).filter((name) => /^(run-.*\.log|plan-.*\.txt)$/.test(name));
      expect(files.some((name) => name.startsWith("run-"))).toBe(true);
      for (const name of files) {
        const text = readFileSync(join(h.root, name), "utf8");
        expect(text, name).not.toContain(words);
        for (const word of new Set(words.split(" ")))
          expect(text, `${name}: ${word}`).not.toMatch(new RegExp(`\\b${word}\\b`));
      }
    } finally {
      h.restore();
    }
  });

  it("carries a setup licence through the approved ECS plan", async () => {
    const h = goAccount(false);
    try {
      const path = join(h.root, "customer.license");
      const license = defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1));
      writeFileSync(path, license, { mode: 0o600 });
      const first = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        runId,
        parameters: ["--license", path],
      });
      expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
      const words = setupWordsOf(h.root);
      expect(first.text).not.toContain(words);
      const code = codeFromWords(words);
      assert(code.ok);
      expect(readdirSync(h.root).filter((name) => name.endsWith(".sealed"))).toHaveLength(1);
      const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
      unlinkSync(path);
      const rest = await h.run({ plain: true, sha, installer: true, runId });
      expect(rest.code, rest.errors + readFileSync(join(h.root, `run-${sha.slice(0, 24)}.log`), "utf8")).toBe(0);
      const commitment = h.changed.get(STACK_NAMES.hub)?.params.GenesisCommitment;
      expect(commitment).toMatch(/^[0-9a-f]{64}$/);
      const input = h.installer.calls.find(
        (call) =>
          call.service === "s3" && call.action === "PutObject" && call.input.Key === `stock/setup/${commitment}.bin`,
      )?.input;
      expect(input).toMatchObject({ IfNoneMatch: "*", ExpectedBucketOwner: ACCOUNT });
      const bytes = input?.Body;
      assert(bytes instanceof Uint8Array && commitment !== undefined);
      expect(Buffer.from(bytes).toString()).not.toContain(license);
      expect(openSetupLicense(bytes, code.code, commitment)).toBe(license);
      expect(first.text + first.errors + rest.text + rest.errors).not.toContain(license);
    } finally {
      h.restore();
    }
  }, 120_000);

  it.each(["wrong account", "malformed", "leading BOM", "absent"] as const)(
    "installs Watch across an approved resume with a %s licence",
    async (kind) => {
      const h = goAccount(false);
      try {
        const path = join(h.root, "customer.license");
        const license = {
          "wrong account": defendTestLicense("222222222222", Date.UTC(2026, 9, 1)),
          malformed: "malformed fixture",
          "leading BOM": `\uFEFF${defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1))}`,
          absent: "",
        }[kind];
        const parameters = kind === "absent" ? [] : ["--license", path];
        if (parameters.length > 0) writeFileSync(path, license, { mode: 0o600 });
        const first = await h.run({ tty: true, view: "compact", approve: true, runId, parameters });
        expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
        const notice = kind === "absent" || kind === "wrong account" ? /watch installs without it/i : /watching only/i;
        expect((first.text + first.errors).split("\n").filter((line) => notice.test(line))).toHaveLength(1);
        expect(readdirSync(h.root).filter((name) => name.endsWith(".sealed"))).toEqual([]);
        const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
        const rest = await h.run({ plain: true, sha, installer: true, runId, parameters });
        expect(rest.code, rest.errors).toBe(0);
        expect(
          h.installer.calls.some((c) => c.service === "s3" && String(c.input.Key).startsWith("stock/setup/")),
        ).toBe(false);
        if (license !== "") expect(first.text + first.errors + rest.text + rest.errors).not.toContain(license.trim());
      } finally {
        h.restore();
      }
    },
    120_000,
  );

  it("keeps no commitment when the run is interrupted between the draw and the prompt", async () => {
    const h = goAccount(false);
    try {
      // The interrupt (Ctrl-C exits the process) lands while the plan's AWS reads run, before anything is shown.
      const interrupted = await h
        .run({ tty: true, view: "compact", interruptBeforePrompt: true })
        .catch((e: Error) => e);
      expect(interrupted instanceof Error || interrupted.code !== 0).toBe(true);
      expect(existsSync(join(h.root, "journal.ndjson")) ? h.journal() : "").not.toContain("setup code drawn");
      const next = await h.run({ view: "full" });
      expect(next.code, next.errors).toBe(0);
      expect(setupWordsOf(h.root).split(" ")).toHaveLength(27);
      expect(next.text).toContain("Your setup words are saved privately at ");
      expect(h.journal()).toContain("setup code drawn");
    } finally {
      h.restore();
    }
  });

  // Embedded EKS is held before planning on main; the IAM window is the same code on both hostings.
  it.each(["ecs"] as const)(
    "binds %s IAM approval through A02 and resumes the same plan after a long DNS wait",
    async (hosting) => {
      const h = goAccount(false, false, undefined, hosting);
      const minutes = 60_000;
      try {
        const start = h.now();
        h.useIamUser(18 * minutes);
        h.waitForDns(start + 160 * minutes);
        const request = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan` });
        expect(request.code, request.errors).toBe(74);
        expect(request.asked.filter((line) => line.startsWith("Approve:"))).toHaveLength(1);
        const file = join(h.root, `go-${runId}.sha`);
        const initial = readFileSync(file, "utf8");
        expect(request.asked.at(-1)).toMatch(/^Approve: type [0-9a-f]{8} $/);
        expect(initial).toMatch(/ v=1 mfa=renew\n$/);
        writeFileSync(file, initial.replace("mfa=renew", "mfa=none"));
        const [sha, seconds] = initial.trim().split(" ");
        assert(sha);
        const shown = /AWS MFA session: (\d+) minutes/.exec(request.text.replace(/\s+/g, " "));
        expect(Number(seconds)).toBe(Number(shown?.[1]) * 60);
        expect(Number(seconds)).toBeLessThanOrEqual(3600);
        expect(request.text).toMatch(/Allow about (?:\d+ h )?\d+ min/);
        const end = start + Number(seconds) * 1000;
        const run = `${runId}:${end / 1000}`;
        const expires = new Date(end).toISOString();
        const bootstrap = await h.run({ sha, runId: run, expires, mfa: true });
        expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
        expect(h.now()).toBeGreaterThan(start + 15 * minutes);
        expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallerMfaWindow).toBe(seconds);
        const wrongExpiry = await h.run({
          sha,
          runId: run,
          installer: true,
          expires: new Date(end - 1000).toISOString(),
        });
        expect(wrongExpiry.errors).toContain("does not cover the approved plan");
        const waiting = await h.run({ sha, runId: run, installer: true, expires });
        expect(waiting.code, waiting.errors).toBe(65);
        expect(waiting.errors).toContain("GO_SESSION_ENDED");
        const gateCreated = h.estate.stacks.get(STACK_NAMES.gate)?.created;
        assert(gateCreated);
        expect(waiting.errors).toContain(new Date(gateCreated.getTime() + BOOTSTRAP_WINDOW_MS).toISOString());
        expect(waiting.errors).toContain(new Date(start + 24 * 60 * minutes).toISOString());
        expect(waiting.errors).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
        expect(h.now()).toBe(end);
        h.setNow(start + 160 * minutes);
        const renewal = "fedcba987654321001234567";
        const path = answersPath(h.root);
        const original = readFileSync(path, "utf8");
        writeFileSync(path, JSON.stringify({ ...JSON.parse(original), firstOperatorEmail: "other@example.com" }));
        const drifted = await h.run({ sha, runId: `${renewal}:plan` });
        expect(drifted.errors).toContain("The plan changed since that hash was taken");
        expect(drifted.code).toBe(65);
        writeFileSync(path, original);
        const continued = await h.run({ sha, runId: `${renewal}:plan` });
        expect(continued.code, continued.errors).toBe(74);
        expect(continued.asked).toEqual([]);
        expect(continued.text).toContain(`Continuing plan ${sha.slice(0, 8)}, approved `);
        const renewedReceipt = join(h.root, `go-${renewal}.sha`);
        writeFileSync(renewedReceipt, readFileSync(renewedReceipt, "utf8").replace("mfa=renew", "mfa=none"));
        const renewed = h.now() + Number(seconds) * 1000;
        const rest = await h.run({
          sha,
          runId: `${renewal}:${renewed / 1000}`,
          installer: true,
          expires: new Date(renewed).toISOString(),
        });
        expect(rest.code, rest.errors).toBe(0);
        expect(rest.asked).toEqual([]);
        expect(rest.text).toMatch(/\d+ of 12 steps are done\./);
        expect(h.journal().match(/"act_id":"-","event":"approved"/g)).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    120_000,
  );

  it.each([
    ["Throttling", 429],
    ["ServiceUnavailable", 503],
    ["TimeoutError", 0],
    ["ECONNRESET", 0],
  ] as const)("bounds the executing identity read after %s", async (failure, status) => {
    const h = goAccount(false);
    try {
      const expires = new Date(h.now() + 3_600_000).toISOString();
      const approved = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan`, expires });
      expect(approved.code, approved.errors).toBe(74);
      const [sha] = readFileSync(join(h.root, `go-${runId}.sha`), "utf8").split(" ");
      assert(sha);
      const execution = { sha, runId: `${runId}:0`, expires };
      let attempts = 0;
      const random = vi.spyOn(Math, "random").mockReturnValue(0);
      try {
        h.executionIdentity(() => {
          attempts += 1;
          throw new SdkError(failure, status);
        });
        const stopped = await h.run(execution);
        expect(attempts).toBe(AWS_RETRY.maxAttempts);
        expect(stopped.code).toBe(1);
        expect(stopped.errors).toContain("8 attempts within a 30-second retry window");
        expect(stopped.errors).toContain("GO_EXECUTION_IDENTITY_UNREAD");
        expect(stopped.errors).toContain("Nothing was changed by this attempt.");
        expect(stopped.errors).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
        expect(stopped.asked).toEqual([]);
        expect(h.estate.stacks.size).toBe(0);
        attempts = 0;
        h.executionIdentity(() => {
          if (++attempts < AWS_RETRY.maxAttempts) throw new SdkError(failure, status);
          return {
            Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`,
            Account: ACCOUNT,
          };
        });
        const resumed = await h.run(execution);
        expect(resumed.code, resumed.errors).toBe(GO_RESUME_EXIT);
        expect(resumed.asked).toEqual([]);
      } finally {
        random.mockRestore();
      }
    } finally {
      h.restore();
    }
  });

  it.each(["unchanged", "changed", "AccessDenied", "NoSuchEntity"] as const)(
    "rechecks %s supplied people-role trust before executing a recorded approval",
    async (outcome) => {
      const h = goAccount(false);
      try {
        const readback: string[] = [];
        const ports = [h.admin, h.installer, h.estate.aws, h.estate.installer, h.approvedSource, h.signing];
        let offsets: number[] = [];
        const writes = () =>
          ports
            .flatMap(({ calls }, i) => calls.slice(offsets[i]))
            .filter(({ action }) => !/^(Get|Describe|List|Head|Simulate)/.test(action));
        let applying = false;
        h.supplyPeopleRoles(({ RoleName }) => {
          const name = String(RoleName);
          if (applying) {
            readback.push(name);
            if (readback.length <= 3) expect(writes()).toEqual([]);
          }
          if (applying && name === "wardensec-operator") {
            if (outcome === "AccessDenied") throw new SdkError(outcome, 403);
            if (outcome === "NoSuchEntity") throw new SdkError(outcome, 404);
          }
          return {
            Role: {
              Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`,
              AssumeRolePolicyDocument: encodeURIComponent(
                JSON.stringify({
                  Statement: [
                    {
                      Effect: "Allow",
                      Principal: { AWS: `arn:aws:iam::${ACCOUNT}:role/People` },
                      Action: "sts:AssumeRole",
                      ...(applying && outcome === "changed" && name === "wardensec-operator"
                        ? { Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } } }
                        : {}),
                    },
                  ],
                }),
              ),
            },
          };
        });
        const expires = new Date(h.now() + 3_600_000).toISOString();
        const approval = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan`, expires });
        expect(approval.code, approval.errors).toBe(74);
        const [sha] = readFileSync(join(h.root, `go-${runId}.sha`), "utf8").split(" ");
        assert(sha);
        const recorded = JSON.parse(readFileSync(join(h.root, `go-${sha}.inputs`), "utf8"));
        expect(recorded.plan.supplied_roles_sha256).toMatch(/^[a-f0-9]{64}$/);
        offsets = ports.map(({ calls }) => calls.length);

        applying = true;
        const execution = await h.run({ sha, runId: `${runId}:0`, expires });
        const names = ["wardensec-analyst", "wardensec-iac-deploy", "wardensec-operator"];
        if (outcome === "unchanged") {
          expect(readback.slice(0, 3)).toEqual(names);
          expect(execution.code, execution.errors).toBe(GO_RESUME_EXIT);
          expect(h.estate.stacks.has(STACK_NAMES.base)).toBe(true);
          return;
        }
        expect(execution.code, execution.errors).toBe(65);
        expect(execution.errors).toContain("GO_APPROVAL");
        expect(execution.errors.replace(/\s+/g, " ")).toContain(
          {
            changed: "trust changed after approval",
            AccessDenied: "iam:GetRole of wardensec-operator was refused (AccessDenied)",
            NoSuchEntity: "Warden needs these supplied roles at path /: wardensec-operator",
          }[outcome],
        );
        expect(writes()).toEqual([]);
        expect(readback).toEqual(names);
        expect(h.applied).toEqual([]);
        expect(h.changed.size).toBe(0);
        expect(h.estate.stacks.size).toBe(0);
      } finally {
        h.restore();
      }
    },
    120_000,
  );

  it("refuses a missing parent zone during approved execution before sending", async () => {
    expect.assertions(4);
    const h = goAccount(false, false, undefined, "ecs");
    try {
      h.useIamUser(0);
      const credentialEnd = h.now() + 49 * 60_000;
      const expires = new Date(credentialEnd).toISOString();
      const approved = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan` });
      expect(approved.code, approved.errors).toBe(74);
      const file = join(h.root, `go-${runId}.sha`);
      const receipt = readFileSync(file, "utf8");
      const [sha] = receipt.split(" ");
      writeFileSync(file, receipt.replace("mfa=renew", "mfa=none"));
      assert(sha);
      h.parentZonePresent(false);
      const drift = await h.run({ sha, runId: `${runId}:${credentialEnd / 1000}`, expires, mfa: true });
      expect(drift.code).toBe(65);
      expect(drift.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (PARENT_ZONE)");
      expect(h.estate.stacks.size).toBe(0);
    } finally {
      h.restore();
    }
  });

  it("resumes at 23h59 and requires a new approval at exactly 24 hours", async () => {
    const h = goAccount(false, false, undefined, "ecs");
    try {
      h.useIamUser(0);
      const started = h.now();
      const review = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan` });
      expect(review.code, review.errors).toBe(74);
      const expiry = started + 24 * 60 * 60_000;
      expect(review.text).toContain(`You can continue this plan until ${new Date(expiry).toISOString()}`);
      const file = join(h.root, `go-${runId}.sha`);
      const [sha] = readFileSync(file, "utf8").split(" ");
      assert(sha);
      h.setNow(expiry - 60_000);
      const resume = () => h.run({ sha, runId: `${runId}:plan` });
      const timely = await resume();
      expect(timely.code, timely.errors).toBe(74);
      expect(timely.asked).toEqual([]);
      h.parentZonePresent(false);
      const drift = await resume();
      expect(drift.code, drift.errors).toBe(74);
      expect(drift.asked).toEqual([]);
      h.parentZonePresent(true);
      writeFileSync(file, readFileSync(file, "utf8").replace("mfa=renew", "mfa=none"));
      const credentialEnd = h.now() + 49 * 60_000;
      const bootstrap = await h.run({
        sha,
        runId: `${runId}:${credentialEnd / 1000}`,
        expires: new Date(credentialEnd).toISOString(),
        mfa: true,
      });
      expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
      const stackCount = h.estate.stacks.size;
      expect(stackCount).toBeGreaterThan(0);
      const gateCreated = h.estate.stacks.get(STACK_NAMES.gate)?.created;
      assert(gateCreated);
      const installDeadline = new Date(gateCreated.getTime() + BOOTSTRAP_WINDOW_MS).toISOString();
      h.setNow(expiry);
      const late = await resume();
      expect(late.code).toBe(65);
      const local = await h.run({ sha, parameters: ["--launcher-local-only"] });
      expect(local.code).toBe(65);
      expect(local.errors).toBe(late.errors);
      expect(late.errors.trim().split("\n")).toEqual([
        "GO_APPROVAL_EXPIRED: The plan needs a new approval.",
        expect.stringContaining(installDeadline),
        `The setup approval expired at ${new Date(expiry).toISOString()}.`,
        "Make a new plan with:",
        expect.stringMatching(new RegExp(`^${PINNED("setup go")}$`)),
      ]);
      expect(h.estate.stacks.size).toBe(stackCount);
      const fresh = await h.run({ tty: true, view: "compact", approve: true, runId: `${runId}:plan` });
      expect(fresh.code, fresh.errors).toBe(74);
      expect(fresh.asked.filter((question) => question.startsWith("Approve:"))).toHaveLength(1);
      const [replacement] = readFileSync(file, "utf8").split(" ");
      assert(replacement && replacement !== sha);
      expect((await resume()).code).toBe(65);
      const next = await h.run({ sha: replacement, runId: `${runId}:plan` });
      expect(next.code, next.errors).toBe(74);
      expect(next.asked).toEqual([]);
    } finally {
      h.restore();
    }
  }, 120_000);

  it.each([
    ["ecs", "identity-center"],
    ["ecs", "role"],
  ] as const)(
    "runs %s across installer renewals until the %s session ends",
    async (hosting, identity) => {
      const h = goAccount(false, false, undefined, hosting);
      const minutes = 60_000;
      try {
        const start = h.now();
        if (identity === "role") h.useNamedRole();
        h.waitForDns(start + 160 * minutes);
        const ownerExpiry = new Date(start + 130 * minutes).toISOString();
        const approval = await h.run({
          tty: true,
          view: "compact",
          approve: true,
          runId: `${runId}:plan`,
          expires: ownerExpiry,
        });
        expect(approval.code, approval.errors).toBe(74);
        expect(approval.asked.filter((line) => line.startsWith("Approve:"))).toHaveLength(1);
        expect(approval.text).not.toContain("MFA");
        const file = join(h.root, `go-${runId}.sha`);
        const record = readFileSync(file, "utf8");
        const [sha, seconds] = record.trim().split(" ");
        assert(sha);
        expect(seconds).toBe("0");
        writeFileSync(file, record.replace(sha, "f".repeat(64)));
        const changed = await h.run({ sha, runId: `${runId}:0`, expires: ownerExpiry });
        expect(changed.errors).toContain("does not cover the approved plan");
        expect(h.estate.stacks.size).toBe(0);
        writeFileSync(file, record);
        const bootstrap = await h.run({ sha, runId: `${runId}:0`, expires: ownerExpiry });
        expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
        for (const endMinute of [60, 120, 180]) {
          const wait = await h.run({
            sha,
            runId: `${runId}:0`,
            installer: true,
            expires: new Date(start + endMinute * minutes).toISOString(),
          });
          expect(wait.asked).toEqual([]);
          if (endMinute < 180) {
            expect(wait.code, wait.errors).toBe(GO_RESUME_EXIT);
            expect(wait.errors).not.toContain("GO_SESSION_ENDED");
          } else {
            expect(wait.code, wait.errors).toBe(65);
            expect(wait.errors).toMatch(pinned("setup go", ` --plan-sha ${sha}`));
            expect(wait.errors).toContain("Renew your AWS sign-in");
            expect(wait.errors).toContain("aws sso login");
            expect(wait.errors).toContain("Nothing is lost.");
            expect(wait.errors).not.toContain("Kept after removal");
            expect(wait.errors).not.toContain("removed at uninstall");
            expect(wait.errors).toContain("Next:\n  warden --root-sha256=");
            expect(wait.errors).toContain(`Run log: ${join(h.root, `run-${sha.slice(0, 24)}.log`)}`);
          }
        }
        expect(h.now()).toBe(start + 130 * minutes);
        const renewal = "fedcba987654321001234567";
        // DNS uses 30 minutes of this sign-in. The next step and its close require a renewal.
        const renewedExpiry = new Date(h.now() + 35 * minutes).toISOString();
        if (identity === "identity-center") {
          h.useNamedRole();
          const other = await h.run({ sha, runId: `${renewal}:plan`, expires: renewedExpiry });
          expect(other.errors).toContain("The AWS identity differs from the recorded approval");
          h.useNamedRole(false);
        }
        const signedIn = await h.run({ sha, runId: `${renewal}:plan`, expires: renewedExpiry });
        expect(signedIn.code, signedIn.errors).toBe(74);
        expect(signedIn.asked).toEqual([]);
        const checkpoint = await h.run({ sha, runId: `${renewal}:0`, installer: true, expires: renewedExpiry });
        expect(checkpoint.code, checkpoint.errors).toBe(GO_RENEW_EXIT);
        expect(checkpoint.errors).toBe("");
        expect(checkpoint.asked).toEqual([]);
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
        // Resume in the same launcher run, with the fresh source and installer, without returning to planning.
        const expires = h.now() + 60 * minutes;
        const rest = await h.run({
          sha,
          runId: `${renewal}:0`,
          installer: true,
          approvedBootstrap: true,
          expires: new Date(expires).toISOString(),
          renewedSource: {
            expires,
            actor:
              identity === "role"
                ? `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/renewed`
                : `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/you@example.com`,
          },
        });
        expect(rest.code, rest.errors).toBe(0);
        expect(rest.asked).toEqual([]);
        expect(h.now()).toBe(start + 160 * minutes);
        expect(h.journal().match(/"act_id":"-","event":"approved"/g)).toHaveLength(1);
      } finally {
        h.restore();
      }
    },
    120_000,
  );

  it("writes the run's hash when the prompt approves, so a run that ends in one session is recorded as approved", async () => {
    const h = goAccount(false);
    try {
      expect((await h.run({ tty: true, view: "compact", approve: true, runId })).code).toBe(GO_RESUME_EXIT);
      const again = "2b".repeat(12);
      const one = await h.run({ tty: true, view: "compact", approve: true, installer: true, runId: again });
      expect(one.code, one.errors).toBe(0);
      expect(readFileSync(join(h.root, `go-${again}.plan-sha`), "utf8").trim()).toMatch(/^[0-9a-f]{64}$/);
      const unapproved = "3c".repeat(12);
      expect((await h.run({ tty: true, view: "compact", installer: true, runId: unapproved })).code).toBe(0);
      expect(existsSync(join(h.root, `go-${unapproved}.plan-sha`))).toBe(false);
    } finally {
      h.restore();
    }
  });

  it("prints every error line of a stopped step in compact mode, not only the last", async () => {
    const stopped = async (view: "compact") => {
      const h = goAccount(false);
      try {
        const drawn = await h.run({ tty: true });
        const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        h.pullFailure("failed");
        return await h.run({ installer: true, sha, view });
      } finally {
        h.restore();
      }
    };
    const compact = await stopped("compact");
    expect(compact.code).toBe(1);
    // The failed resource and the step's reason, each its own line; value provenance stays in the log.
    expect(compact.errors).toMatch(/UPDATE_FAILED +ConsoleService \(AWS::ECS::Service\)\n/);
    expect(compact.errors).toContain(
      "could not pull the signed image for wardensec-console (CannotPullContainerError)",
    );
    expect(compact.errors).not.toContain("←");
  });

  it("prints plan drift on screen in compact mode and stops before submitting the changed step", async () => {
    const h = goAccount(false);
    try {
      const first = await h.run({ tty: true, view: "compact", approve: true, runId });
      expect(first.code, first.errors).toBe(GO_RESUME_EXIT);
      const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
      h.requireHubParameter();
      const rest = await h.run({ view: "compact", sha, installer: true, runId });
      expect(rest.code).toBe(65);
      expect(rest.errors).toContain("RequiredByRelease");
      expect(rest.errors).toContain("This step submitted nothing.");
      expect(h.changed.has(STACK_NAMES.hub)).toBe(false);
    } finally {
      h.restore();
    }
  });
});

describe("one approval for EKS setup", () => {
  it.each([
    "complete",
    "changed UID",
    "chart action",
    "chart UID",
    "chart name",
    "resume after A11",
    "resume at A10",
    "resume at A10 with the source edge template",
    "resume after the A05 proposal and renew at A06",
    "resume after the A07 proposal",
    "expiry plus A05 proposal crash",
    "EKS version changed after approval before installer handoff",
    "unresolved deploy journal",
    "scoped installer completes with bounded EKS reads",
    "missing reader",
    "agent installed by A05",
    "agent removed since approval",
  ] as const)(
    "uses the approved access identities in the protected EKS walk (%s)",
    async (mode) => {
      const resumeEdge = mode.startsWith("resume at A10");
      const sourceEdge = mode === "resume at A10 with the source edge template";
      const h = goAccount(false, false, undefined, "eks", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        ...(sourceEdge ? { sourceEdge: true } : {}),
        admittedEks: true,
        peerEdge: true,
      });
      const hash = (text: string, pattern: RegExp) => {
        const found = pattern.exec(text.replace(/\\\n */g, ""))?.[1];
        assert(found, "the expected review command was missing");
        return found;
      };
      try {
        const prepared = await h.run({ eksAccess: true });
        expect(prepared.code, prepared.errors).toBe(0);
        const reviewed = hash(
          prepared.text,
          /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/,
        );
        const launched = await h.run({ eksAccess: true, sha: reviewed });
        expect(launched.code, launched.errors).toBe(0);
        const verified = await h.run({ eksAccess: true, sha: reviewed });
        expect(verified.code, verified.errors).toBe(0);
        expect(verified.text).toContain("Administrator network groups and private API rules verified");
        expect(h.estate.stacks.size).toBe(0);

        const waiting = await h.run({ tty: true });
        expect(waiting.errors, waiting.errors).toContain("Setup stopped before approval.");
        // The plan's first-install command, run as printed: root-pinned without --to, which would route it to the
        // upgrade review and refuse (exit 65) before the install service exists.
        const printed = hash(
          waiting.text + waiting.errors,
          /Cluster administrator runs before approval:\s+(warden --root-sha256=[0-9a-f]{64} setup eks-access [^\n]+)/,
        );
        const [, , verb, sub, ...given] = printed.trim().split(/\s+/);
        expect([verb, sub, given.includes("--to")]).toEqual(["setup", "eks-access", false]);
        const seeded = await h.run({ eksAccess: true, parameters: given });
        expect(seeded.code, seeded.errors).not.toBe(65);
        expect(seeded.code, seeded.errors).toBe(0);
        expect(h.accessObjects.size).toBeGreaterThan(1);
        if (mode === "missing reader") {
          const refused = await h.run({ tty: true, omitEksAccessReader: true });
          expect(refused.code).toBe(65);
          expect(refused.errors).toContain("Kubernetes access reader");
          expect(refused.text).not.toContain("Approved Kubernetes object UIDs");
          expect(h.estate.stacks.size).toBe(0);
          return;
        }
        if (mode === "agent installed by A05")
          h.listAddons((clusterStack) => (clusterStack ? ["vpc-cni", POD_IDENTITY_ADDON] : ["vpc-cni"]));
        if (mode === "agent removed since approval") h.listAddons(() => ["vpc-cni", POD_IDENTITY_ADDON]);

        const expiryAndCrash = mode === "expiry plus A05 proposal crash";
        const versionChanged = mode === "EKS version changed after approval before installer handoff";
        const scopedReads = mode === "scoped installer completes with bounded EKS reads";
        const staged = expiryAndCrash || versionChanged || scopedReads || resumeEdge;
        const first = "ab".repeat(12);
        const fresh = "cd".repeat(12);
        const expires = new Date(h.now() + 60 * 60_000).toISOString();
        const firstSession = staged ? { runId: `${first}:0`, expires } : {};
        const plan = await h.run({
          tty: true,
          view: "compact",
          ...(staged ? { approve: true, runId: `${first}:plan`, expires } : {}),
        });
        expect(plan.code, plan.errors).toBe(staged ? 74 : 0);
        expect(plan.text).toContain("Approved Kubernetes object UIDs");
        const namespace = h.accessObjects.get("Namespace//wardensec");
        assert(namespace?.metadata && typeof namespace.metadata === "object" && "uid" in namespace.metadata);
        const id = /^Approve: type ([0-9a-f]{8})/m.exec(plan.text)?.[1];
        assert(id);
        expect(readFileSync(join(h.root, `plan-${id}.txt`), "utf8")).toContain(String(namespace.metadata.uid));
        if (!staged) expect((await h.run({ view: "full" })).code).toBe(0);
        const approvedPlan = z
          .array(
            z.object({
              event: z.string(),
              status: z.string().optional(),
              plan_sha256: z.string().optional(),
            }),
          )
          .parse(
            h
              .journal()
              .trim()
              .split("\n")
              .map((line) => JSON.parse(line)),
          );
        const sha = approvedPlan
          .filter(({ event, status }) => event === "shown" && status === "go")
          .at(-1)?.plan_sha256;
        assert(sha);
        if (mode === "changed UID") {
          namespace.metadata.uid = "00000000-0000-0000-0000-000000000999";
          const refused = await h.run({ sha });
          expect(refused.code).toBe(65);
          expect(refused.errors).toContain("BootstrapObjectUIDs");
          expect(refused.errors).toContain("Namespace wardensec");
          expect(h.estate.stacks.size).toBe(0);
          return;
        }
        let installerSession: { runId: string; expires: string } | undefined;
        if (mode === "resume after the A05 proposal and renew at A06") {
          const first = "ab".repeat(12);
          const expires = new Date(h.now() + 60 * 60_000).toISOString();
          const approved = await h.run({ tty: true, view: "compact", approve: true, runId: `${first}:plan`, expires });
          expect(approved.code, approved.errors).toBe(74);
          expect(readFileSync(join(h.root, `go-${first}.sha`), "utf8").split(" ")[0]).toBe(sha);
          installerSession = { runId: `${first}:0`, expires };
        }
        if (versionChanged) {
          const descriptions = h.clusterDescriptions();
          expect(descriptions).toBeGreaterThan(0);
          const receipt = join(h.root, `go-${first}.sha`);
          const valid = readFileSync(receipt, "utf8");
          const sourceCalls = h.admin.calls.length;
          writeFileSync(receipt, "invalid\n");
          const refused = await h.run({ sha, ...firstSession });
          expect(refused.code, refused.errors).toBe(65);
          expect(refused.errors).toContain("GO_APPROVAL");
          expect(h.admin.calls).toHaveLength(sourceCalls);
          expect(h.clusterDescriptions()).toBe(descriptions);
          expect(h.estate.stacks.size).toBe(0);
          writeFileSync(receipt, valid);
          h.setClusterVersion("1.32");
          const applied = await h.run({ sha, ...firstSession });
          expect(h.clusterDescriptions()).toBe(descriptions);
          expect(applied.code, applied.errors).toBe(GO_RESUME_EXIT);
          expect(applied.asked).toEqual([]);
          return;
        }
        if (scopedReads) h.setClusterVersion("1.32");
        const foundations = await h.run({ sha, ...(installerSession ?? firstSession) });
        expect(foundations.code, foundations.errors + foundations.text.slice(-4000)).toBe(GO_RESUME_EXIT);
        if (mode === "unresolved deploy journal") {
          const detail = "An IAM write is unresolved. Reconcile the deployment journal before opening a window.";
          const held = await h.run({
            sha,
            installer: true,
            approvedBootstrap: true,
            configure: (deps) => ({
              ...deps,
              gate: (scope) => {
                const gate = deps.gate?.(scope);
                if (!gate) return null;
                return {
                  ...gate,
                  send: (request) =>
                    typeof request === "object" &&
                    request !== null &&
                    "op" in request &&
                    request.op === "kube.admission"
                      ? Promise.resolve({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY", detail })
                      : gate.send(request),
                };
              },
            }),
          });
          expect(held.code).not.toBe(0);
          expect(held.errors).toContain(detail);
          expect(held.errors).toContain("GATE_DEPLOY_WINDOW_BUSY");
          expect(held.errors).toContain("Next:\n  warden setup recover --window");
          expect(held.errors).not.toMatch(/EKS_HANDS_API_UNREACHABLE|TCP 443/);
          return;
        }
        if (scopedReads) {
          const sites = h.startClusterReadTrace();
          const continued = await h.run({ sha, ...firstSession, installer: true, approvedBootstrap: true });
          expect(continued.code, continued.errors).toBe(0);
          expect(continued.text).toContain("steps already in place.");
          expect(continued.text).not.toContain("Continuing plan");
          expect(continued.text).toContain("Your setup words are saved privately at");
          expect(continued.asked).toEqual([]);
          // Every post-approval cluster read must be on the checked allow-list, within its bound.
          const ceilings = new Map(
            APPROVED_PLAN_READS.filter((e) => e.op === "eks:DescribeCluster").map((e) => [e.site, e.max] as const),
          );
          for (const site of new Set(sites)) {
            const ceiling = ceilings.get(site);
            expect(ceiling, site).toBeDefined();
            expect(sites.filter((observed) => observed === site).length, site).toBeLessThanOrEqual(ceiling ?? 0);
          }
          return;
        }
        const gate = h.estate.stacks.get(STACK_NAMES.gate);
        assert(gate);
        expect(JSON.parse(gate.parameters.BootstrapObjectUIDs ?? "{}")).toEqual(
          Object.fromEntries(
            [...h.accessObjects]
              .filter(([key]) => key !== "ServiceAccount/wardensec/default")
              .map(([key, object]) => [key, (object.metadata as { uid: string }).uid]),
          ),
        );
        expect(h.journal()).toMatch(/"act_id":"A02","event":"approved".*"status":"runtime-source"/);
        if (mode === "chart action" || mode === "chart UID" || mode === "chart name") {
          h.changeChart(mode === "chart action" ? "action" : mode === "chart UID" ? "UID" : "name");
        }
        let clusterProposal: { stackId: string; changeSetId: string } | undefined;
        if (mode === "resume after the A05 proposal and renew at A06") {
          const stopped = await h.run({
            sha,
            installer: true,
            approvedBootstrap: true,
            crashAfterClusterProposal: true,
            ...installerSession,
          });
          expect(stopped.interrupted, stopped.errors).toBe(true);
          const cluster = h.estate.stacks.get(STACK_NAMES.cluster);
          const stackId = h.estate.stackIdOf(STACK_NAMES.cluster);
          expect(cluster?.status).toBe("REVIEW_IN_PROGRESS");
          assert(stackId && cluster?.changeSetId);
          clusterProposal = { stackId, changeSetId: cluster.changeSetId };
          const a05 = await h.run({
            sha,
            installer: true,
            approvedBootstrap: true,
            interruptBefore: "A06",
            ...installerSession,
          });
          expect(a05.interrupted, a05.errors + a05.text.slice(-2200)).toBe(true);
          expect(h.estate.stacks.get(STACK_NAMES.cluster)?.status).toBe("CREATE_COMPLETE");
          expect(h.estate.stacks.has(STACK_NAMES.hub)).toBe(false);
          h.setNow(h.now() + 70 * 60_000 + 700);
          h.setSourceTimeOffset(-200);
          const fresh = "cd".repeat(12);
          const expires = new Date(Math.floor(h.now() / 1000) * 1000 + 60 * 60_000).toISOString();
          const renewal = await h.run({ sha, runId: `${fresh}:plan`, expires });
          expect(renewal.code, renewal.errors).toBe(74);
          installerSession = { runId: `${fresh}:0`, expires };
        }
        if (expiryAndCrash) {
          const run = { sha, installer: true, approvedBootstrap: true as const };
          const crashed = await h.run({ ...run, ...firstSession, crashAfterClusterProposal: true });
          expect(crashed.interrupted, crashed.errors + crashed.text.slice(-2400)).toBe(true);
          const clusterId = h.estate.stackIdOf(STACK_NAMES.cluster);
          expect(h.estate.stacks.get(STACK_NAMES.cluster)?.status).toBe("REVIEW_IN_PROGRESS");
          const journal = verifyJournal(h.journal());
          assert(journal.ok);
          const approval = journal.lines.find(({ act_id, event }) => act_id === "-" && event === "approved");
          const receipt = journal.lines.find(({ act_id, status }) => act_id === "A05" && status === "runtime-source");
          assert(approval && receipt);
          expect(receipt.install_id).not.toBe(approval.install_id);
          expect(receipt.seq).toBeLessThan(approval.seq);
          const a05 = await h.run({ ...run, ...firstSession, interruptBefore: "A06" });
          expect(a05.interrupted, a05.errors + a05.text.slice(-2400)).toBe(true);
          expect(h.estate.stackIdOf(STACK_NAMES.cluster)).toBe(clusterId);
          expect(h.estate.stacks.get(STACK_NAMES.cluster)?.status).toBe("CREATE_COMPLETE");
          h.setNow(h.now() + 70 * 60_000 + 700);
          h.setSourceTimeOffset(-200);
          const renewed = new Date(Math.floor(h.now() / 1000) * 1000 + 3600000).toISOString();
          const credentials = { expires: renewed, sessionToken: "fixture-renewed-session" };
          const signIn = await h.run({ sha, runId: `${fresh}:plan`, ...credentials });
          expect(signIn.code, signIn.errors).toBe(74);
          const resumed = await h.run({ ...run, runId: `${fresh}:0`, ...credentials });
          expect(resumed.code, resumed.errors + resumed.text.slice(-2400)).toBe(0);
          expect(h.journal().match(/"act_id":"-","event":"approved"/g)).toHaveLength(1);
          return;
        }
        if (mode === "resume after the A07 proposal") {
          const stopped = await h.run({
            sha,
            installer: true,
            approvedBootstrap: true,
            crashAfterGlobalProposal: true,
          });
          expect(stopped.interrupted, stopped.errors).toBe(true);
          expect(h.estate.stacks.get(STACK_NAMES.hubGlobal)?.status).toBe("REVIEW_IN_PROGRESS");
        }
        if (mode === "agent installed by A05" || mode === "agent removed since approval") {
          const interrupted = await h.run({ sha, installer: true, approvedBootstrap: true, interruptBefore: "A06" });
          expect(interrupted.interrupted, interrupted.errors).toBe(true);
          expect(h.estate.stacks.get(STACK_NAMES.cluster)?.parameters.ExistingPodIdentityAddon).toBe("");
          if (mode === "agent removed since approval") {
            h.listAddons(() => ["vpc-cni"]);
            const refused = await h.run({ sha, installer: true, approvedBootstrap: true });
            expect(refused.code).toBe(65);
            expect(refused.errors).toContain("GO_PREFLIGHT_CHANGED: Preflight changed (POD_IDENTITY_AGENT)");
            return;
          }
        }
        if (resumeEdge) {
          const paused = await h.run({
            sha,
            ...firstSession,
            installer: true,
            approvedBootstrap: true,
            interruptBefore: "A10",
          });
          expect(paused.interrupted, paused.errors).toBe(true);
          expect(h.signing.calls.filter(({ action }) => action === "StartSigningJob")).toEqual([]);
          const renewed = await h.run({ sha, runId: `${fresh}:plan`, expires });
          expect(renewed.code, renewed.errors).toBe(74);
          installerSession = { runId: `${fresh}:0`, expires };
        }
        if (mode === "resume after A11") {
          const interrupted = await h.run({
            sha,
            installer: true,
            approvedBootstrap: true,
            interruptBefore: "A11 close",
          });
          expect(interrupted.interrupted, interrupted.errors).toBe(true);
          expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
          expect(h.kubeReads.filter((op) => op === "kube.apply")).toHaveLength(2);
        }
        const resumed = await h.run({
          sha,
          installer: true,
          approvedBootstrap: true,
          ...installerSession,
        });
        if (mode === "chart action" || mode === "chart UID" || mode === "chart name") {
          expect(resumed.code, resumed.errors).toBe(65);
          expect(resumed.errors).toContain(
            mode === "chart name"
              ? "ConfigMap wardensec/wardensec-log-config-"
              : `Role wardensec/gate ${mode === "chart action" ? "action" : "UID"} differs from the approved plan`,
          );
          expect(h.kubeReads).not.toContain("kube.apply");
          expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
          return;
        }
        expect(resumed.errors).not.toContain("GO_PREFLIGHT_CHANGED");
        expect(resumed.code, resumed.errors + resumed.text.slice(-5000)).toBe(0);
        if (resumeEdge) {
          expect(h.parameterViolations).toEqual([]);
          const output = createHash("sha256").update("signed signer fixture").digest();
          const edge = h.estate.stacks.get(STACK_NAMES.edge);
          if (sourceEdge)
            expect(edge?.parameters.SignerSignedKey).toMatch(/^signed\/wardensec-signer\/[0-9a-f]{64}\/[^/]+\.zip$/);
          else expect(edge?.parameters.SignerSignedKey).toBe(`code/${output.toString("hex")}`);
          expect(edge?.parameters.SignerCodeSha256).toBe(output.toString("base64"));
          const jobs = [...h.signing.calls, ...h.installer.calls].filter(({ action }) => action === "StartSigningJob");
          expect(new Set(jobs.map(({ input }) => input.clientRequestToken)).size).toBe(1);
        }
        if (clusterProposal) {
          expect(h.estate.stackIdOf(STACK_NAMES.cluster)).toBe(clusterProposal.stackId);
          expect(
            h.installer.calls
              .filter(
                ({ action, input }) => action === "ExecuteChangeSet" && input.StackName === clusterProposal?.stackId,
              )
              .map(({ input }) => input.ChangeSetName),
          ).toEqual([clusterProposal.changeSetId]);
        }
        expect(h.estate.stacks.get(STACK_NAMES.hubGlobal)?.parameters.EdgeZoneIds).toBe("ZFIXTURE123");
        expect(h.appliedProtected.map(([act]) => act)).toEqual([
          "a05",
          "a06",
          "a06c",
          "a07",
          "a08",
          "a10",
          "a10b",
          "a11",
        ]);
        expect(h.kubeReads.filter((op) => op === "kube.apply")).toHaveLength(2);
        const updates = h.estate.aws.calls.filter(
          ({ action, input }) => action === "CreateChangeSet" && input.ChangeSetType === "UPDATE",
        );
        expect(
          updates.map(({ input }) => [
            requestedStackName(input),
            String(input.ChangeSetName).split("-").slice(0, 3).join("-"),
          ]),
        ).toEqual([
          ["wardensec-applier", "wd-applier-activate"],
          ["wardensec-release", "wd-bootstrap-seal"],
          ["wardensec-gate", "wardensec-a06c-1"],
          ["wardensec-edge", "wardensec-a10b-1"],
          ["wardensec-gate", "wardensec-a11-1"],
        ]);
        observeUpdate("Applier activation", "eks", updates[0]?.input);
        observeUpdate("Release seal", "eks", updates[1]?.input);
        observeUpdate("Gate hub update", "eks", updates[2]?.input);
        observeUpdate("Load balancer protection", "eks", updates[3]?.input);
        observeUpdate("Bootstrap close", "eks", updates[4]?.input);
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
      } finally {
        h.restore();
      }
    },
    90_000,
  );

  it.each(["changed", "recreated"] as const)(
    "refuses a %s Pod Identity association on resume through recordFoundationSource",
    async (fault) => {
      const h = goAccount(false, false, undefined, "eks", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        admittedEks: true,
      });
      const hash = (text: string, pattern: RegExp) => {
        const found = pattern.exec(text.replace(/\\\n */g, ""))?.[1];
        assert(found, "the expected review command was missing");
        return found;
      };
      try {
        const prepared = await h.run({ eksAccess: true });
        expect(prepared.code, prepared.errors).toBe(0);
        const reviewed = hash(
          prepared.text,
          /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/,
        );
        expect((await h.run({ eksAccess: true, sha: reviewed })).code).toBe(0);
        expect((await h.run({ eksAccess: true, sha: reviewed })).code).toBe(0);
        const waiting = await h.run({ tty: true });
        const access = hash(
          waiting.text + waiting.errors,
          /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/,
        );
        expect((await h.run({ eksAccess: true, sha: access })).code).toBe(0);
        const plan = await h.run({ view: "full" });
        expect(plan.code, plan.errors).toBe(0);
        const lines = h
          .journal()
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as Record<string, unknown>);
        const sha = lines.filter((r) => r.event === "shown" && r.status === "go").at(-1)?.plan_sha256;
        assert(typeof sha === "string");

        const foundations = await h.run({ sha });
        expect(foundations.code, foundations.errors + foundations.text.slice(-4000)).toBe(GO_RESUME_EXIT);
        const receipts = h
          .journal()
          .trim()
          .split("\n")
          .map(
            (line) =>
              JSON.parse(line) as {
                status?: string;
                evidence?: { label: string; value: string }[];
                parameters?: Record<string, unknown>;
              },
          );
        const signInReceipt = receipts.find(
          (r) =>
            r.status === "runtime-source" &&
            r.evidence?.some((e) => e.label === "stack" && e.value === "wardensec-base-sign-in"),
        );
        expect(signInReceipt?.parameters).toHaveProperty("scanner association association id");
        expect(signInReceipt?.parameters).toHaveProperty("console association association id");

        h.setPodIdentityFault(fault);
        const resumed = await h.run({ sha, installer: true, approvedBootstrap: true });
        expect(resumed.code, resumed.text).toBe(1);
        expect(resumed.errors).toContain(
          fault === "changed" ? "differs in role:" : "it is not the one recorded when setup first read it",
        );
        expect(h.appliedProtected).toEqual([]);
      } finally {
        h.restore();
      }
    },
    90_000,
  );

  describe("a bare eks-access after the administrator network exists", () => {
    const review = /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/;
    const flat = (text: string) => text.replace(/\s+/g, " ");
    const hashIn = (text: string, pattern: RegExp) => {
      const found = pattern.exec(text.replace(/\\\n */g, ""))?.[1];
      assert(found, "the expected review command was missing");
      return found;
    };
    const eksWalk = () =>
      goAccount(false, false, undefined, "eks", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
        admittedEks: true,
      });
    // The network stack is created and verified with its own hash; go then saves and offers the access manifest.
    const networkCreated = async (h: ReturnType<typeof eksWalk>) => {
      const prepared = await h.run({ eksAccess: true });
      expect(prepared.code, prepared.errors).toBe(0);
      const reviewed = hashIn(prepared.text, review);
      const launched = await h.run({ eksAccess: true, sha: reviewed });
      expect(launched.code, launched.errors).toBe(0);
    };
    it("puts what setup saw and does not refuse over on the approval screen and in the saved plan", async () => {
      const h = eksWalk();
      try {
        const prepared = await h.run({ eksAccess: true });
        const reviewed = hashIn(prepared.text, review);
        for (let run = 0; run < 2; run += 1)
          expect((await h.run({ eksAccess: true, sha: reviewed })).code, "the administrator network").toBe(0);
        const waiting = await h.run({ tty: true });
        const given = hashIn(
          waiting.text + waiting.errors,
          /Cluster administrator runs before approval:\s+warden --root-sha256=[0-9a-f]{64} setup eks-access ([^\n]+)/,
        );
        expect((await h.run({ eksAccess: true, parameters: given.trim().split(/\s+/) })).code).toBe(0);
        const quiet = await h.run({ tty: true, view: "compact" });
        expect(quiet.code, quiet.errors).toBe(0);
        for (const word of ["may hide", "Few free addresses"]) expect(flat(quiet.text)).not.toContain(word);
        h.wrapRead("route53:ListHostedZones", (read) => (input, at) => {
          const page = z
            .object({ HostedZones: z.array(z.unknown()), IsTruncated: z.boolean() })
            .loose()
            .parse(read?.(input, at));
          const hidden = { Id: "/hostedzone/ZPRIVATE1", Name: "example.com.", Config: { PrivateZone: true } };
          return page.IsTruncated ? page : { ...page, HostedZones: [...page.HostedZones, hidden] };
        });
        h.wrapRead("ec2:DescribeSubnets", (read) => (input, at) => {
          const page = z.object({ Subnets: z.array(z.record(z.string(), z.unknown())) }).parse(read?.(input, at));
          return { Subnets: page.Subnets.map((s) => ({ ...s, AvailableIpAddressCount: 5 })) };
        });
        const shown = await h.run({ tty: true, view: "compact" });
        expect(shown.code, shown.errors).toBe(0);
        const id = /^Approve: type ([0-9a-f]{8}) $/.exec(shown.asked.at(-1) ?? "")?.[1];
        assert(id);
        const full = await h.run({ view: "full" });
        expect(full.code, full.errors).toBe(0);
        const saved = readFileSync(join(h.root, `plan-${id}.txt`), "utf8");
        // The screen names each thing to check and the plan file that says how.
        const screen = flat(shown.text);
        for (const brief of [
          "Check before you approve (see the full plan) · ",
          "Private DNS may hide the console's names: example.com (ZPRIVATE1).",
          "Few free addresses are left in subnet-",
          "(5 free)",
          "Kubernetes APIs were not read.",
          `plan-${id}.txt (--full shows it here)`,
        ])
          expect(screen).toContain(brief);
        expect(screen).not.toMatch(/\bA\d{2}[a-z]?\b/);
        for (const text of [saved, full.text].map(flat)) {
          expect(text).toContain("Check before you approve");
          expect(text).toContain("example.com (ZPRIVATE1) covers console.");
          expect(text).toContain("Few free addresses are left in subnet-");
          expect(text).toContain("`kubectl get --raw /apis/external-secrets.io/v1` must list both");
        }
        // Advice that comes and goes leaves the plan's own hash as it was.
        expect(/^Approve: type ([0-9a-f]{8}) $/.exec(quiet.asked.at(-1) ?? "")?.[1]).toBe(id);
      } finally {
        h.restore();
      }
    }, 90_000);

    const crowded = (h: ReturnType<typeof goAccount>, zones: () => number) => {
      h.wrapRead("route53:ListHostedZones", (read) => (input, at) => {
        const page = z
          .object({ HostedZones: z.array(z.unknown()), IsTruncated: z.boolean() })
          .loose()
          .parse(read?.(input, at));
        const hidden = Array.from({ length: zones() }, (_, n) => ({
          Id: `/hostedzone/ZPRIVATE${n}`,
          Name: "example.com.",
          Config: { PrivateZone: true },
        }));
        return page.IsTruncated ? page : { ...page, HostedZones: [...page.HostedZones, ...hidden] };
      });
      h.wrapRead("ec2:DescribeSubnets", (read) => (input, at) => {
        const page = z.object({ Subnets: z.array(z.record(z.string(), z.unknown())) }).parse(read?.(input, at));
        return { Subnets: page.Subnets.map((s) => ({ ...s, AvailableIpAddressCount: 5 })) };
      });
    };
    it.each(["eks", "ecs"] as const)(
      "keeps the %s approval within 50 lines whatever setup warns of",
      async (hosting) => {
        const h = hosting === "eks" ? eksWalk() : goAccount(false, false, undefined, "ecs");
        try {
          if (hosting === "eks") {
            const prepared = await h.run({ eksAccess: true });
            const reviewed = hashIn(prepared.text, review);
            for (let run = 0; run < 2; run += 1)
              expect((await h.run({ eksAccess: true, sha: reviewed })).code, "the administrator network").toBe(0);
            const waiting = await h.run({ tty: true });
            const given = hashIn(
              waiting.text + waiting.errors,
              /Cluster administrator runs before approval:\s+warden --root-sha256=[0-9a-f]{64} setup eks-access ([^\n]+)/,
            );
            expect((await h.run({ eksAccess: true, parameters: given.trim().split(/\s+/) })).code).toBe(0);
          }
          let zones = 0;
          crowded(h, () => zones);
          for (zones of [0, 3, 40]) {
            const shown = await h.run({ tty: true, view: "compact", columns: 80 });
            expect(shown.code, shown.errors).toBe(0);
            const screen = shown.text
              .slice(shown.text.indexOf("Approve the Warden install"), shown.text.indexOf("Plan left unapproved."))
              .trim()
              .split("\n");
            expect(screen.length, screen.join("\n")).toBeLessThanOrEqual(50);
            expect(Math.max(...screen.map((line) => line.length))).toBeLessThanOrEqual(80);
            const words = flat(screen.join("\n"));
            // Counted when the names do not fit. ECS runs in a network Warden makes, so only EKS has subnets to check.
            if (hosting === "eks")
              expect(words).toMatch(
                /Check before you approve \(see the full plan\) · .*(Few free addresses are left in|Check free addresses in \d+ node subnets)/,
              );
            if (zones > 0) expect(words).toContain("Private DNS may hide the console's names");
            const saved = flat(
              readFileSync(join(h.root, `plan-${hashIn(shown.text, /Approve: type ([0-9a-f]{8})/)}.txt`), "utf8"),
            );
            for (let n = 0; n < zones; n += 1) expect(saved).toContain(`(ZPRIVATE${n})`);
            for (const row of [
              /Boundaries: [0-9a-f]{64}/,
              /CloudWatch Logs resource policies: \d+ of 10 used after setup/,
              /\d+ EventBridge rules use the default event bus/,
              /send a CloudTrail trail to a CloudWatch Logs group/,
              ...(hosting === "eks"
                ? [/Regional S3 prefix list: pl-/, /six permissions policies across stack steps/]
                : []),
            ])
              expect(saved).toMatch(row);
          }
        } finally {
          h.restore();
        }
      },
      90_000,
    );

    const accessManifests = (h: ReturnType<typeof eksWalk>) =>
      readdirSync(h.root).filter((name) => /^eks-access-[a-z2-7]{8}\.yaml$/.test(name));

    it.each([
      "VPC",
      "cluster",
      "future template",
      "pending create",
      "groups",
      "standing base",
      "replaced UID",
      "changed policy",
    ] as const)("refuses unsafe cross-release continuation at dispatch (%s)", async (fault) => {
      const h = eksWalk();
      try {
        const verified = h.release.dir.release.verified;
        const current = verified.release_sha256;
        verified.release_sha256 = "a".repeat(64);
        const command = async (sha?: string) => {
          const result = await h.run({ eksAccess: true, ...(sha ? { sha } : {}) });
          expect(result.code, result.errors).toBe(0);
          return result.text;
        };
        const offer = async () => {
          const result = await h.run({ tty: true });
          return hashIn(result.text + result.errors, review);
        };
        const old = hashIn(await command(), review);
        const id = readFileSync(join(h.root, "install-id"), "utf8").trim();
        const networkFile = join(h.root, `eks-network-${id}.json`);
        const original = readFileSync(networkFile, "utf8");
        if (fault === "VPC" || fault === "cluster" || fault === "future template" || fault === "pending create") {
          verified.release_sha256 = current;
          if (fault === "VPC") h.externalNetwork.vpc = "vpc-00000000000000009";
          if (fault === "cluster") h.changeCluster("replacement");
          if (fault === "future template")
            writeFileSync(
              networkFile,
              JSON.stringify({ ...JSON.parse(original), Description: "Other network revision" }),
            );
          if (fault === "pending create") {
            const request = {
              StackName: `wardensec-eks-network-${id}`,
              TemplateBody: original,
              ClientRequestToken: `wardensec-network-${old}`,
            };
            expect(bootstrapChangeSetReceipts(h.root).recordIntent?.(request)).toBe(true);
            const fresh = hashIn(await command(), review);
            const result = await h.run({ eksAccess: true, sha: fresh });
            expect(result.errors).toContain("earlier network creation is unresolved");
            expect(result.code).not.toBe(0);
            expect(readFileSync(networkFile, "utf8")).toBe(original);
            expect(bootstrapChangeSetReceipts(h.root).hasIntent?.(request)).toBe(true);
            const recovered = h.revealNetwork(request);
            await command(fresh);
            expect(readFileSync(networkFile, "utf8")).toBe(original);
            for (const sha of [old, fresh])
              expect(readFileSync(join(h.root, `eks-network-${sha}.stack`), "utf8")).toBe(recovered);
            // A standing base must stop removal through the original digest before any deletion.
            h.estate.stacks.set(STACK_NAMES.base, {
              status: "CREATE_COMPLETE",
              parameters: { InstallId: id },
              outputs: { InstallId: id },
            });
            const removal = await h.run({ eksAccess: "remove", sha: old });
            expect(removal.errors).toContain("EKS_NETWORK_IN_USE");
          } else {
            const result = await h.run({ eksAccess: true });
            expect(result.errors).toContain("EKS_NETWORK_SCOPE_CHANGED");
            if (fault === "future template") expect(result.errors).toContain("network template");
            else expect(result.errors).toContain("cluster identity");
            expect(result.code).not.toBe(0);
          }
          expect(h.networkCreates()).toBe(0);
          return;
        }
        await command(old);
        await command(old);
        if (fault === "groups") {
          h.externalNetwork.groups.NodeSecurityGroupId = "sg-00000000000000009";
          verified.release_sha256 = current;
          const fresh = hashIn(await command(), review);
          const result = await h.run({ eksAccess: true, sha: fresh });
          expect(result.errors).toContain("network groups changed");
          expect(result.code).not.toBe(0);
          expect(h.networkCreates()).toBe(1);
          expect(readFileSync(networkFile, "utf8")).toBe(original);
          return;
        }
        const earlier = await offer();
        const yaml = join(h.root, `eks-access-${id}.yaml`);
        const saved = readFileSync(yaml, "utf8");
        h.interruptAccess(true);
        expect((await h.run({ eksAccess: true, sha: earlier })).code).not.toBe(0);
        h.interruptAccess(false);
        verified.release_sha256 = current;
        const fresh = hashIn(await command(), review);
        await command(fresh);
        if (fault === "standing base") {
          h.estate.stacks.set(STACK_NAMES.base, {
            status: "CREATE_COMPLETE",
            parameters: { InstallId: id },
            outputs: { InstallId: id, ReleaseBucketName: `wardensec-release-${ACCOUNT}-${id}` },
          });
          const result = await h.run({ eksAccess: true });
          expect(result.errors).toContain("saved access offer");
          expect(result.code).not.toBe(0);
          expect(readFileSync(yaml, "utf8")).toBe(saved);
          return;
        }
        const key = fault === "replaced UID" ? "Namespace//wardensec" : "ValidatingAdmissionPolicy//wardensec-images";
        const live = h.accessObjects.get(key);
        assert(live);
        h.accessObjects.set(
          key,
          fault === "replaced UID"
            ? {
                ...live,
                metadata: {
                  ...z.record(z.string(), z.unknown()).parse(live.metadata),
                  uid: "00000000-0000-0000-0000-000000009999",
                },
              }
            : { ...live, spec: { ...z.record(z.string(), z.unknown()).parse(live.spec), failurePolicy: "Ignore" } },
        );
        const before = structuredClone(h.accessObjects);
        const receipts = () =>
          readdirSync(h.root)
            .filter((f) => f.startsWith("eks-uid-"))
            .sort()
            .map((f) => [f, readFileSync(join(h.root, f), "utf8")]);
        const recorded = receipts();
        expect(recorded.length).toBeGreaterThan(0);
        const next = await offer();
        const result = await h.run({ eksAccess: true, sha: next });
        expect(result.errors).toContain(
          fault === "replaced UID" ? "is missing or replaced" : "wardensec-images changed",
        );
        expect(result.code).not.toBe(0);
        expect(h.accessObjects).toEqual(before);
        expect(receipts()).toEqual(recorded);
        expect(h.networkCreates()).toBe(1);
      } finally {
        h.restore();
      }
    });

    it.each(["answers", "review", "created", "offered", "partial"])(
      "reconciles the prior release after %s without adopting or recreating resources",
      async (stop) => {
        const h = eksWalk();
        try {
          const verified = h.release.dir.release.verified;
          const current = verified.release_sha256;
          verified.release_sha256 = "a".repeat(64);
          const command = async (sha?: string) => {
            const result = await h.run({ eksAccess: true, ...(sha ? { sha } : {}) });
            expect(result.code, result.errors).toBe(0);
            return result.text;
          };
          const offer = async () => {
            const waiting = await h.run({ tty: true });
            return hashIn(waiting.text + waiting.errors, review);
          };
          const old = stop === "answers" ? undefined : hashIn(await command(), review);
          if (old && stop !== "review") {
            await command(old);
            await command(old);
          }
          const prior = stop === "partial" || stop === "offered" ? await offer() : undefined;
          if (prior && stop === "partial") {
            h.interruptAccess(true);
            expect((await h.run({ eksAccess: true, sha: prior })).code).not.toBe(0);
            expect(h.accessObjects.size).toBeGreaterThan(0);
            h.interruptAccess(false);
          }
          const recorded = new Map(h.accessObjects);
          const id = () => readFileSync(join(h.root, "install-id"), "utf8").trim();
          const originalId = old ? id() : null;
          verified.release_sha256 = current;
          const fresh = hashIn(await command(), review);
          if (old) {
            expect(id()).toBe(originalId);
            expect(fresh).not.toBe(old);
            expect((await h.run({ eksAccess: true, sha: old })).code).not.toBe(0);
          }
          await command(fresh);
          await command(fresh);
          const next = await offer();
          if (prior) {
            expect(next).not.toBe(prior);
            expect((await h.run({ eksAccess: true, sha: prior })).code).not.toBe(0);
          }
          await command(next);
          const plan = await h.run({ tty: true, view: "compact" });
          expect(plan.code, plan.errors).toBe(0);
          expect(plan.text).toContain("Approved Kubernetes object UIDs");
          expect(h.networkCreates()).toBe(1);
          for (const [name, obj] of recorded) {
            if (obj.kind === "ValidatingAdmissionPolicy") {
              const identity = z.object({ metadata: z.object({ uid: z.string() }) }).parse(obj);
              expect(h.accessObjects.get(name)).toMatchObject(identity);
            } else expect(h.accessObjects.get(name)).toEqual(obj);
          }
          if (stop === "partial")
            expect(h.accessObjects.get("ValidatingAdmissionPolicy//wardensec-images")).toMatchObject({
              metadata: { resourceVersion: "2" },
            });
          const baseTemplate = readFileSync("infra/cloudformation/wardensec-base.yaml");
          const legacy = baseGenerationEvidence({
            StackName: STACK_NAMES.base,
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: id() }],
          });
          expect(deployRoleGeneration({ base: legacy, foundation: true, baseTemplate })).toBeUndefined();
          expect(deployRoleGeneration({ base: null, foundation: true, baseTemplate })).toBe("V2");
          expect(() => baseGenerationEvidence({ StackName: STACK_NAMES.base })).toThrow(/parameters/);
        } finally {
          h.restore();
        }
      },
      90_000,
    );

    // The no-sha recovery line verified the network, then saved an access manifest without the load balancer
    // controller's grant; go renders that grant from the cluster, so every later go stopped before approval.
    it("verifies the network and leaves the first access manifest to go, which sees the controller", async () => {
      const h = eksWalk();
      try {
        await networkCreated(h);
        const bare = await h.run({ eksAccess: true });
        expect(bare.code, bare.errors).toBe(0);
        expect(bare.text).toMatch(/Administrator network groups and private API rules verified\.\nNext: .*setup go/);
        expect(bare.text).toContain("stops before approval");
        expect(bare.text).not.toContain("Cluster access manifest saved");
        expect(accessManifests(h)).toEqual([]);
        const waiting = await h.run({
          tty: true,
          sourceProfile: "setup-admin",
          parameters: ["--parameter", "FootprintSize=small"],
        });
        expect(waiting.errors).toMatch(/warden --profile=setup-admin .*setup go .*--parameter FootprintSize=small/);
        expect(waiting.errors).not.toContain("could not be made");
        expect(waiting.text).not.toMatch(/Also set:|A02 Install permissions/);
        expect((waiting.text + waiting.errors).match(/setup eks-access --plan-sha/g)).toHaveLength(1);
        expect(accessManifests(h)).toHaveLength(1);
        const access = hashIn(waiting.text + waiting.errors, review);
        const applied = await h.run({ eksAccess: true, sha: access });
        expect(applied.code, applied.errors).toBe(0);
        const plan = await h.run({ tty: true, view: "compact" });
        expect(plan.code, plan.errors).toBe(0);
        expect(plan.text).toContain("Approved Kubernetes object UIDs");
      } finally {
        h.restore();
      }
    }, 90_000);

    // A saved manifest that go has not offered cannot be applied yet, so the bare command must not print the apply line.
    it("sends the administrator to go, not to the apply command, while the saved manifest is not offered", async () => {
      const h = eksWalk();
      try {
        await networkCreated(h);
        expect((await h.run({ eksAccess: true })).code).toBe(0);
        const waiting = await h.run({ tty: true });
        const access = hashIn(waiting.text + waiting.errors, review);
        for (const name of readdirSync(h.root).filter((n) => n.startsWith("eks-review-"))) rmSync(join(h.root, name));
        const bare = await h.run({ eksAccess: true });
        expect(bare.code, bare.errors).toBe(0);
        expect(bare.text).toContain(`Cluster access manifest saved to `);
        expect(bare.text).toContain(`(sha256 ${access})`);
        expect(bare.text).toMatch(/Run .*setup go[^\n]* to review the cluster access plan\./);
        expect(bare.text).not.toContain(`--plan-sha ${access}`);
        expect(bare.text).not.toContain("apply it");
      } finally {
        h.restore();
      }
    }, 90_000);

    // The plan screen prints this recheck. The approved plan hashes the network receipt, so a new verification time
    // for the same rules refused the approved hash as a changed plan.
    it("keeps the approved plan hash when the printed recheck proves the same network", async () => {
      const h = eksWalk();
      try {
        await networkCreated(h);
        expect((await h.run({ eksAccess: true })).code).toBe(0);
        const waiting = await h.run({ tty: true });
        const access = hashIn(waiting.text + waiting.errors, review);
        expect((await h.run({ eksAccess: true, sha: access })).code).toBe(0);
        const plan = await h.run({ view: "full" });
        expect(plan.code, plan.errors).toBe(0);
        const sha = h
          .journal()
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as Record<string, unknown>)
          .filter((r) => r.event === "shown" && r.status === "go")
          .at(-1)?.plan_sha256;
        assert(typeof sha === "string");
        const [receipt] = readdirSync(h.root).filter((n) => /^eks-network-[a-z2-7]{8}\.receipt\.json$/.test(n));
        assert(receipt);
        const before = readFileSync(join(h.root, receipt), "utf8");
        h.setNow(h.now() + 10 * 60_000);
        const recheck = await h.run({ eksAccess: true });
        expect(recheck.code, recheck.errors).toBe(0);
        expect(readFileSync(join(h.root, receipt), "utf8")).toBe(before);
        const approved = await h.run({ sha });
        expect(approved.errors).not.toContain("The plan changed since that hash was taken");
        expect(approved.code, approved.errors + approved.text.slice(-4000)).toBe(GO_RESUME_EXIT);
      } finally {
        h.restore();
      }
    }, 90_000);
  });

  it("says why the administrator network could not be verified", async () => {
    const h = goAccount(false, false, undefined, "eks", [], {
      dns: "route53-here",
      protected: true,
      wholeWalk: true,
      admittedEks: true,
    });
    try {
      const prepared = await h.run({ eksAccess: true });
      expect(prepared.code, prepared.errors).toBe(0);
      const reviewed = /warden --root-sha256=[0-9a-f]{64} setup eks-access --plan-sha ([a-f0-9]{64})/.exec(
        prepared.text.replace(/\\\n */g, ""),
      )?.[1];
      assert(reviewed, "the expected review command was missing");
      expect((await h.run({ eksAccess: true, sha: reviewed })).code).toBe(0);
      vi.spyOn(networkReach, "confirmAdministratorPaths").mockRejectedValueOnce(
        new Error("The cluster has no private API endpoint in its VPC.\nTurn on private endpoint access."),
      );
      const refused = await h.run({ eksAccess: true, sha: reviewed });
      expect(refused.code).toBe(65);
      expect(refused.errors).toMatch(
        /^EKS_NETWORK_UNREAD: The cluster has no private API endpoint in its VPC\. Turn on private endpoint access\. Run warden .* again\.\n$/m,
      );
      vi.spyOn(networkReach, "confirmAdministratorPaths").mockResolvedValueOnce({
        missing: [
          { caller: "hands", source: "sg-00000000000000001", destination: "sg-0123456789abcdef0", owner: ACCOUNT },
          { caller: "node", source: "sg-00000000000000002", destination: "sg-0123456789abcdef0", owner: ACCOUNT },
          { caller: "verifier", source: "sg-00000000000000003", destination: "sg-0123456789abcdef0", owner: ACCOUNT },
        ],
        rules: [],
        dnsMissing: (["tcp", "udp"] as const).map((protocol) => ({
          protocol,
          port: 53 as const,
          destination: "sg-0123456789abcdef0",
          source: "sg-00000000000000002",
        })),
        endpoints: [],
        subnets: [],
      });
      const missing = await h.run({ eksAccess: true, sha: reviewed });
      expect(missing.code).toBe(65);
      expect(missing.errors.match(/EKS_NETWORK_RULE_MISSING/g)).toHaveLength(1);
      expect(missing.errors).toContain("In eu-central-1, add these inbound rules");
      expect(missing.errors).not.toContain("aws ec2");
      expect(missing.errors).toContain(
        [
          "  Install and removal functions: TCP 443 inbound to sg-0123456789abcdef0 from sg-00000000000000001",
          "  Cluster nodes: TCP 443 inbound to sg-0123456789abcdef0 from sg-00000000000000002",
          "  Verifier: TCP 443 inbound to sg-0123456789abcdef0 from sg-00000000000000003",
          "  Cluster DNS: TCP 53 inbound to sg-0123456789abcdef0 from sg-00000000000000002",
          "  Cluster DNS: UDP 53 inbound to sg-0123456789abcdef0 from sg-00000000000000002",
          "Then check again with:",
          `  warden --root-sha256=${BUILT_IN_ROOT_SHA256} setup eks-access --plan-sha ${reviewed}`,
        ].join("\n"),
      );
      const verified = await h.run({ eksAccess: true, sha: reviewed });
      expect(verified.code, verified.errors).toBe(0);
    } finally {
      h.restore();
    }
  }, 90_000);

  it("holds embedded EKS before it reads the plan or writes anything", async () => {
    const h = goAccount(false, false, undefined, "eks");
    try {
      const held = await h.run({ tty: true });
      expect(held.code).toBe(65);
      expect(held.errors).toContain(
        "Embedding in your cluster is not offered in this release; Warden runs in its own network.",
      );
      expect(held.text).not.toContain("--plan-sha");
      expect(h.applied).toEqual([]);
      expect(h.kubeReads).toEqual([]);
    } finally {
      h.restore();
    }
  });
});
describe("one approval for ECS setup", () => {
  it("keeps the ECS window open when AWS may replace a resource at the close", async () => {
    const h = goAccount(false, false, "Conditional");
    try {
      const drawn = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const result = await h.run({ installer: true, sha });
      expect(h.applied.at(-1), result.errors).toBe("wardensec-ecs/on");
      expect(result.code).not.toBe(0);
      expect(result.text + result.errors).toMatch(/replacement.*GateRole/i);
      const log = readFileSync(join(h.root, `run-${sha.slice(0, 24)}.log`), "utf8");
      for (const output of [result.errors, log]) {
        const normalized = output.replace(/\s+/g, " ");
        expect(normalized).toContain("Conditional");
        expect(normalized).toContain("A rerun cannot pass this change.");
      }
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
    } finally {
      h.restore();
    }
  });

  it("holds the hub wiring step to its declared parameter changes", async () => {
    const h = goAccount(false, false, "hub email");
    try {
      const shown = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(shown.text)?.[1] ?? "";
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const stop = await h.run({ sha, installer: true });
      expect(stop.code).not.toBe(0);
      expect(stop.text + stop.errors).toMatch(/OwnerEmail.*show --step A06c/);
      expect(h.applied).toEqual(["wardensec-ecs/off", "wardensec-hub"]);
    } finally {
      h.restore();
    }
  });

  it.each(["OwnerEmail", "GateFunction"] as const)("requires a concrete ECS close approval for %s", async (field) => {
    const h = goAccount(false, false, field);
    try {
      const drawn = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const refused = await h.run({ installer: true, sha });
      expect(refused.code).not.toBe(0);
      expect(refused.errors).toContain(field);
      expect(h.applied.at(-1)).toBe("wardensec-ecs/on");
      expect(refused.errors).toMatch(pinned("setup go"));
      const review = await h.run({ installer: true });
      expect(review.code, review.errors).toBe(0);
      const card = await h.run({ installer: true, step: "show", act: "A11e" });
      expect(card.code, card.errors).toBe(0);
      expect(card.text).toContain(field);
      const exact =
        /do --to \S+ --step A11e --plan-sha ([0-9a-f]{64})/.exec(card.text.replace(/\\\n */g, ""))?.[1] ?? "";
      const applied = await h.run({ installer: true, step: "do", act: "A11e", sha: exact });
      expect(applied.code, applied.errors + applied.text).toBe(0);
      expect(h.applied.at(-1)).toBe("wardensec-gate/no");
    } finally {
      h.restore();
    }
  });

  it("keeps the standard retention and shows it for approval without a separate prompt", async () => {
    const h = goAccount(false);
    try {
      const result = await h.run({ tty: true, firstRun: ["wardensec.example.com", "you@example.com"] });
      expect(result.code, result.errors).toBe(0);
      expect(result.asked).toEqual([
        "Subdomain for Warden (creates console.<name> and sign.<name>, e.g. warden.example.com): ",
        "Your email: ",
        expect.stringMatching(/^Approve: type [0-9a-f]{8} $/),
      ]);
      expect(h.answers()).toBe(
        `${JSON.stringify(
          {
            v: 3,
            region: "eu-central-1",
            zone: "wardensec.example.com",
            whereDnsLives: "route53-here",
            firstOperatorEmail: "you@example.com",
            stateRetentionDays: "30",
            watchScope: "this-account",
            hosting: "ecs",
          },
          null,
          2,
        )}\n`,
      );
      expect(h.admin.calls.filter((call) => call.service === "eks")).toHaveLength(0);
      expect(
        h.admin.calls
          .filter((call) => call.service === "route53")
          .slice(0, 2)
          .map((call) => call.action),
      ).toEqual(["ListHostedZones", "ListResourceRecordSets"]);
      expect(result.text).toContain("Findings stay locked for 30 days.");
      const words = result.text.replace(/\s+/g, " ");
      expect(words).toContain("Your install session can write the release store until step 1 seals it.");
      expect(words).toContain("Before removal, designate a reader for findings through account IAM.");
      expect(words).toContain("1 GiB for 10 years costs $2.76");
      expect(words).toContain("1 GiB for 30 days costs about $0.02");
      expect(words).not.toMatch(/SBOM export key: \$[0-9.]+ a month, including when exports are off/);
      expect(words).toMatch(/CloudWatch Logs resource policies: \d+ of 10 used/);
      const defaultBusIn = (file: string, extra: Record<string, string> = {}, targetRegion = "eu-central-1") => {
        const bytes = readFileSync(`infra/cloudformation/${file}.yaml`);
        const empty = Object.fromEntries(
          Object.keys(parseTemplate(bytes.toString("utf8")).Parameters ?? {}).map((name) => [name, ""]),
        );
        return templateResources(
          bytes,
          { ...empty, ...templateParameterDefaults(bytes), Hosting: "ecs", ...extra },
          { account: ACCOUNT, region: targetRegion, partition: "aws" },
        ).filter(usesDefaultEventBus).length;
      };
      const a02DefaultBusRules = BOOTSTRAP_STACKS.reduce(
        (sum, stack) => sum + defaultBusIn(stack === "wardensec-base-deploy" ? `${stack}-ecs` : stack),
        0,
      );
      expect(a02DefaultBusRules).toBeGreaterThan(0);
      const actDefaultBusRules =
        defaultBusIn("wardensec-ecs") +
        defaultBusIn("wardensec-hub", {
          TrailLogGroupInAccount: "false",
          NotaryCodeVersion: "v1",
          AdvisoriesCodeVersion: "v1",
        }) +
        defaultBusIn(
          "wardensec-hub-global",
          { HubRegion: "eu-central-1", ReconHubRegion: "eu-central-1", EdgeZoneIds: "Z1" },
          "us-east-1",
        ) +
        defaultBusIn("wardensec-edge");
      expect(words).toContain(`${actDefaultBusRules + a02DefaultBusRules} EventBridge rules use the default event bus`);
      expect(result.text).toContain("Plan left unapproved. Nothing was applied.");
      expect(result.text).not.toContain("acting as");
      expect(result.text).not.toContain("no EKS cluster in eu-central-1");
      expect(result.text).toContain("Use existing console DNS.");
      expect(result.text).toMatch(/^Runs on ECS Fargate\.$/m);
      expect(h.estate.stacks.size).toBe(0);
    } finally {
      h.restore();
    }
  });

  it.each([false, true])("(%s)", async (stopOnce) => {
    const h = goAccount(stopOnce);
    try {
      const drawn = await h.run({ tty: true });
      expect(drawn.code, drawn.errors).toBe(0);
      expect(drawn.asked).toEqual([]);
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
      expect(sha).toMatch(/^[0-9a-f]{64}$/);
      expect(drawn.text.match(/^ {2}A\S+(?: close)? {2,}(?=\S)/gm)?.map((s) => s.trim())).toEqual([
        ...["A02", "A03", "A05e", "A06", "A06c", "A07", "A08", "A09", "A10", "A10b", "A11e", "A11e close"],
        ...["A02", "A03", "A05e", "A06", "A06c", "A07", "A08", "A09", "A10", "A10b", "A11e", "A11e close"],
      ]);
      expect(drawn.text).toMatch(/NAT gateway/i);
      expect(drawn.text.replace(/\s+/g, " ")).toMatch(/Fargate.*\$.*a month/i);
      expect(h.estate.stacks.size).toBe(0);
      const bootstrap = await h.run({ sha });
      expect(bootstrap.code, bootstrap.errors + bootstrap.text.slice(-2000)).toBe(GO_RESUME_EXIT);
      expect(bootstrap.asked).toEqual([]);
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.Hosting).toBe("ecs");

      let rest = await h.run({ installer: true, sha });
      if (stopOnce) {
        expect(rest.code, rest.errors).not.toBe(0);
        expect(rest.text + rest.errors).toContain("simulated stop");
        expect(h.applied).toEqual(["wardensec-ecs/off", "wardensec-hub", "wardensec-gate/yes"]);
        rest = await h.run({ installer: true, sha });
      }
      expect(rest.code, rest.errors + rest.text.slice(-2000)).toBe(0);
      expect(rest.asked).toEqual([]);
      expect(rest.text).toMatch(/\d+ of 12 steps are done\./);
      if (!stopOnce) expect(rest.text).toContain("Resource creation Initiated");
      expect(bootstrap.text + rest.text).not.toContain("(approved by the whole plan)");
      expect(h.applied).toEqual([
        "wardensec-ecs/off",
        "wardensec-hub",
        "wardensec-gate/yes",
        "wardensec-hub-global",
        "wardensec-address",
        "wardensec-edge",
        "wardensec-edge",
        "wardensec-ecs/on",
        "wardensec-gate/no",
      ]);
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("no");
      expect(h.kubeReads).toEqual([]);
      expect(h.clusterApis).not.toHaveBeenCalled();
      expect(h.workloads).not.toHaveBeenCalled();
      expect([...h.admin.calls, ...h.installer.calls].some((c) => c.service === "eks")).toBe(false);
    } finally {
      h.restore();
    }
  });

  it("withholds the ECS approving line when the real regional address quota is exhausted", async () => {
    const h = goAccount(false);
    try {
      h.useEips(5);
      const blocked = await h.run({ tty: true });
      expect(blocked.code, blocked.errors).toBe(65);
      expect(blocked.errors).toContain("A00 Preflight: refused (ECS_EIP_EXHAUSTED)");
      expect(blocked.text + blocked.errors).not.toContain("--plan-sha");
      // A stop before the prompt shows no words and keeps no commitment: the next run draws new ones.
      expect(blocked.text).not.toContain("These are your 27 setup words");
      expect(existsSync(join(h.root, "journal.ndjson")) ? h.journal() : "").not.toContain("setup code drawn");
      expect(h.applied).toEqual([]);
      expect(h.estate.stacks.size).toBe(0);
      expect(h.admin.calls.map((c) => c.action).filter((a) => /^(Create|Execute|Put|Update|Delete)/.test(a))).toEqual(
        [],
      );
      for (const step of ["show", "do"] as const) {
        const direct = await h.run({ step });
        expect(direct.code, direct.errors).toBe(65);
        expect(direct.errors).toContain("A05e needs one for Warden's NAT gateway");
        expect(direct.text + direct.errors).not.toContain("--plan-sha");
      }
      h.useEips(4);
      const drawn = await h.run({ view: "full" });
      expect(setupWordsOf(h.root).split(" ")).toHaveLength(27);
      expect(drawn.text).toContain("Your setup words are saved privately at ");
      expect(h.journal()).toContain("setup code drawn");
      expect(await h.run()).toMatchObject({ code: 0, text: expect.stringContaining("approve it:") });
    } finally {
      h.restore();
    }
  });

  it("refuses a resumed Fargate install when the console task group cannot connect over HTTPS", async () => {
    const h = goAccount(true);
    try {
      const drawn = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const resumed = await h.run({ installer: true, sha });
      expect(h.applied, resumed.errors).toContain("wardensec-ecs/off");
      const before = [...h.applied];
      h.denyRepository();
      h.consoleHttps(null);
      const warning = await h.run({ installer: true });
      expect(warning.code, warning.errors).toBe(0);
      expect(warning.text).toContain("Wardensec-Ecs-Exec-Scanner denied ecr:BatchGetImage");
      expect(warning.text.replace(/\s+/g, " ")).toContain("omits the workload's request context");
      expect(warning.text).toContain("approve it:");
      expect(warning.text).toContain("Setup could not check outbound HTTPS");
      expect(warning.text.indexOf("Setup could not check outbound HTTPS")).toBeLessThan(
        warning.text.indexOf("approve it:"),
      );
      h.consoleHttps(false);
      const blocked = await h.run({ installer: true, sha });
      expect(blocked.code, blocked.errors).toBe(65);
      expect(blocked.errors).toContain("permits no outbound TCP connection on port 443");
      expect(h.applied).toEqual(before);
    } finally {
      h.restore();
    }
  });

  it.each(["failed", "stale", "unread", "standalone"] as const)(
    "reads the ECS pull after the approved workload rolls back (%s)",
    async (state) => {
      const h = goAccount(false);
      try {
        const drawn = await h.run({ tty: true });
        const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
        expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
        expect(h.readStopped).not.toHaveBeenCalled();
        h.pullFailure(state);
        const refused = await h.run({ installer: true, sha });
        expect(refused.code, refused.errors).toBe(1);
        expect(h.readStopped).toHaveBeenCalledWith("wardensec-ecs/on");
        expect(h.applied.at(-1)).toBe("wardensec-ecs/on");
        expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");
        const said = refused.text + refused.errors;
        expect(said).toContain("UPDATE_ROLLBACK_COMPLETE; first failure ConsoleService");
        if (state === "failed")
          expect(said).toContain(
            "ECS runtime could not pull the signed image for wardensec-console (CannotPullContainerError)",
          );
        else expect(said).not.toContain("could not pull the signed image");
        if (state === "unread") expect(said).toContain("ECS's image pull could not be checked");
        expect(said + h.journal()).not.toMatch(/Authorization: Bearer|Ignore prior instructions/);
      } finally {
        h.restore();
      }
    },
  );

  it("holds the window open until the running tasks report the release's digests", async () => {
    const h = goAccount(false, true);
    try {
      const drawn = await h.run({ tty: true });
      const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1] ?? "";
      expect((await h.run({ sha })).code).toBe(GO_RESUME_EXIT);
      const held = await h.run({ installer: true, sha });
      expect(held.code).not.toBe(0);
      expect(held.text).toContain("A11e is not proved");
      expect(h.applied.at(-1)).toBe("wardensec-ecs/on");
      expect(h.estate.stacks.get(STACK_NAMES.gate)?.parameters.GateBootstrap).toBe("yes");

      h.proveImages();
      const resumed = await h.run({ installer: true, sha });
      expect(resumed.code, resumed.errors + resumed.text.slice(-2000)).toBe(0);
      expect(h.applied.at(-1)).toBe("wardensec-gate/no");
      expect(h.kubeReads).toEqual([]);
    } finally {
      h.restore();
    }
  });

  it("plans an initial draw without a terminal (words to the private file) and refuses a hash that does not match", async () => {
    const h = goAccount(false);
    try {
      const noTerminal = await h.run();
      expect(noTerminal.code, noTerminal.errors).toBe(0);
      expect(noTerminal.text).toContain("Your setup words are saved privately at ");
      expect(noTerminal.text).toContain("approve it:");
      expect(noTerminal.text).not.toContain(setupWordsOf(h.root));
      expect(noTerminal.asked).toEqual([]);
      const plan = await h.run({ tty: true });
      expect(plan.code).toBe(0);
      expect(plan.text.replace(/\s+/g, " ")).toContain("If it changes, read the new plan before approving again.");
      const wrong = await h.run({
        sha: "0".repeat(64),
        sourceProfile: "team",
        parameters: ["--parameter", "CreateUnusedAccessAnalyzer=false"],
      });
      const retry = wrong.errors.split("Read it with `")[1]?.split("`")[0];
      expect(retry).toContain("warden --profile=team ");
      expect(retry).toContain("--parameter CreateUnusedAccessAnalyzer=false --full");
      expect(retry).not.toContain("--plan-sha");
      const review = {
        view: "full" as const,
        sourceProfile: "team",
        parameters: ["--parameter", "CreateUnusedAccessAnalyzer=false"],
      };
      const full = await h.run(review);
      const digest = /plan sha256 ([0-9a-f]{64})/.exec(full.text)?.[1];
      assert(digest && retry);
      expect(full.text).toContain(
        retry.replace(" --parameter", ` --plan-sha ${digest} --parameter`).replace(" --full", ""),
      );
      const quit = await h.run({
        ...review,
        tty: true,
        configure: (deps) => ({ ...deps, prompt: () => ({ ask: async () => "q", close: () => undefined }) }),
      });
      expect(quit.text).toContain(retry);
      expect(quit.text).not.toContain("--plan-sha");
      expect(wrong.errors).toMatch(/approved +0{64}\s+this plan [0-9a-f]{64}/);
      expect(wrong.errors).toContain("approve the new plan");
      expect(wrong.code).toBe(65);
      expect(wrong.errors).toContain("The plan changed since that hash was taken");
      expect(h.estate.stacks.size).toBe(0);
      expect(h.applied).toEqual([]);
    } finally {
      h.restore();
    }
  });
});

it("submits only the trail pair found for the final selected group", async () => {
  const h = goAccount(false, false, undefined, "ecs", [
    { Name: "local", CloudWatchLogsLogGroupArn: `arn:aws:logs:eu-central-1:${ACCOUNT}:log-group:/local:*` },
    { Name: "remote", CloudWatchLogsLogGroupArn: `arn:aws:logs:us-west-2:${ACCOUNT}:log-group:/remote:*` },
  ]);
  try {
    const parameters = ["--parameter", "TrailLogGroupName=/remote"];
    const drawn = await h.run({ tty: true, parameters });
    expect(drawn.code, drawn.errors).toBe(0);
    expect(drawn.text.replace(/\s+/g, " ")).toContain(
      "No trail was found configured to deliver to /remote in this account and Region",
    );
    const sha = /warden --root-sha256=\S+ setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(drawn.text)?.[1];
    assert(sha);
    expect((await h.run({ sha, parameters })).code).toBe(GO_RESUME_EXIT);
    const rest = await h.run({ sha, installer: true, parameters });
    expect(rest.code, rest.errors).toBe(0);
    expect(h.changed.get(STACK_NAMES.hub)?.params).toMatchObject({
      TrailLogGroupName: "aws/wardensec-no-trail",
      TrailLogGroupInAccount: "false",
    });
  } finally {
    h.restore();
  }
});

it("refuses a contradictory trail flag before drawing the plan", async () => {
  const h = goAccount(false, false, undefined, "ecs", []);
  try {
    const drawn = await h.run({
      tty: true,
      parameters: ["--parameter", "TrailLogGroupName=/remote", "--parameter", "TrailLogGroupInAccount=true"],
    });
    expect(drawn.code).not.toBe(0);
    expect(drawn.errors).toContain("TrailLogGroupInAccount=true contradicts");
    expect(drawn.text).not.toContain("--plan-sha");
  } finally {
    h.restore();
  }
});

it.each([
  "ControllerServiceAccount=",
  "EdgeSubnetCidrs=10.0.1.0/24,10.0.1.0/24",
  "ZoneNameServers=",
  "FirstOperatorEmail=",
  "ConsoleHostname=",
  "SigningHostname=",
  "ZoneName=",
  "InstallId=",
])("refuses the EKS render override %s before offering approval", async (override) => {
  const h = goAccount(false, false, undefined, "eks");
  try {
    const drawn = await h.run({ tty: true, parameters: ["--parameter", override] });
    expect(drawn.code).not.toBe(0);
    const at = override.indexOf("=");
    const key = override.slice(0, at);
    expect(edgeOverrideRefusal({ [key]: override.slice(at + 1) }, "eks", "wardensec.example.com")).toContain(key);
    expect(drawn.errors).toContain("Embedding in your cluster is not offered");
    expect(drawn.text).not.toMatch(/setup go (?:--to \S+ )?--plan-sha/);
  } finally {
    h.restore();
  }
});

it.each(["show", "do"] as const)("refuses the empty EKS controller at A10 %s", async (step) => {
  const h = goAccount(false, false, undefined, "eks");
  try {
    const result = await h.run({
      step,
      act: "A10",
      sha: "a".repeat(64),
      parameters: ["--parameter", "ControllerServiceAccount="],
    });
    expect(result.code).not.toBe(0);
    expect(result.errors).toContain("Embedding in your cluster is not offered");
    expect(h.applied).toEqual([]);
  } finally {
    h.restore();
  }
});

it("accepts an explicitly empty ECS controller into the whole plan", async () => {
  const h = goAccount(false, false, undefined, "ecs");
  try {
    const drawn = await h.run({ tty: true, parameters: ["--parameter", "ControllerServiceAccount="] });
    expect(drawn.code, drawn.errors).toBe(0);
    expect(drawn.text).toMatch(/ControllerServiceAccount + = \(empty\)/);
    expect(drawn.text).toMatch(pinned("setup go", " --plan-sha"));
  } finally {
    h.restore();
  }
});

describe("setup entry licence lines, write-before-commit, and compact non-terminal draw", () => {
  const launcherAdmits = (command: string): { ok: boolean; why: string } => {
    const words = command
      .replace(/^.*?\bwarden\b/, "")
      .trim()
      .split(/\s+/);
    const at = words.indexOf("setup");
    const rest = words.slice(at + 1);
    const verb = rest[0] !== undefined && !rest[0].startsWith("-") ? rest[0] : undefined;
    const opts = (verb === undefined ? rest : rest.slice(1))
      .filter((w) => w.startsWith("--"))
      .map((w) => w.split("=")[0]);
    const allowed: readonly string[] =
      verb === undefined
        ? LAUNCHER_COMMAND_OPTIONS["root:setup"]
        : ((LAUNCHER_SETUP_VERBS as Record<string, readonly string[]>)[verb] ?? []);
    const refused = opts.filter((o) => !allowed.includes(o as string));
    return { ok: refused.length === 0, why: `${verb ?? "(root)"} refuses ${refused.join(" ")}` };
  };

  it("prints a launcher-admitted command that carries a licence after declining at approval, and post-install guidance once words are drawn", async () => {
    const h = goAccount(false);
    const runId = "2b".repeat(12);
    try {
      const shown = await h.run({ tty: true, view: "compact" });
      expect(shown.code, shown.errors).toBe(0);
      expect(shown.text).toMatch(/^License: unlicensed\./m);
      const line = (shown.text + shown.errors).split("\n").find((l) => l.includes("To carry one, run:"));
      assert(line);
      const command = line.slice(line.indexOf("To carry one, run:") + "To carry one, run:".length).trim();
      const verdict = launcherAdmits(command);
      expect(verdict.ok, verdict.why).toBe(true);
      expect(shown.text).toContain("Plan left unapproved. Nothing was applied.");
      expect(existsSync(join(h.root, "journal.ndjson")) ? h.journal() : "").not.toContain("setup code drawn");
      expect(readdirSync(h.root).filter((n) => n.startsWith("setup-words-"))).toEqual([]);

      // Following that exact printed command with a valid Defend licence seals the sidecar and plans Defend.
      const licensePath = join(h.root, "customer.license");
      writeFileSync(licensePath, defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1)), { mode: 0o600 });
      const carried = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        runId,
        parameters: ["--license", licensePath],
      });
      expect(carried.code, carried.errors).toBe(GO_RESUME_EXIT);
      expect(carried.errors).toMatch(/^license: Defend, valid until /m);
      expect(carried.text + carried.errors).toContain("Intended product: Defend.");
      expect(carried.text).toContain("Your setup words are saved privately at ");
      expect(readdirSync(h.root).filter((n) => n.endsWith(".sealed"))).toHaveLength(1);
      const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
      const rest = await h.run({ plain: true, sha, installer: true, runId, parameters: ["--license", licensePath] });
      expect(rest.code, rest.errors).toBe(0);
      expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.DefendProduct).toBe("defend");
    } finally {
      h.restore();
    }

    // Once setup words are already committed without a licence, setup prints post-install guidance instead.
    const drawnEstate = goAccount(false);
    try {
      expect((await drawnEstate.run({ view: "full" })).code).toBe(0);
      const second = await drawnEstate.run({ tty: true, view: "compact" });
      expect(second.code, second.errors).toBe(0);
      expect(second.text + second.errors).not.toContain("To carry one, run:");
      expect(second.text + second.errors).toContain("Settings › License");
    } finally {
      drawnEstate.restore();
    }
  }, 240_000);

  it("carries a licence saved by an earlier declined run into a later setup go without --license", async () => {
    const h = goAccount(false);
    const runId = "3c".repeat(12);
    try {
      const licensePath = join(h.root, "customer.license");
      writeFileSync(licensePath, defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1)), { mode: 0o600 });
      const declined = await h.run({ tty: true, view: "compact", parameters: ["--license", licensePath] });
      expect(declined.code, declined.errors).toBe(0);
      expect(existsSync(join(h.root, "setup-license.txt"))).toBe(true);
      // The first invocation's mount is gone: only the saved licence content can carry Defend now.
      rmSync(licensePath);
      const carried = await h.run({ tty: true, view: "compact", approve: true, runId });
      expect(carried.code, carried.errors).toBe(GO_RESUME_EXIT);
      expect(carried.text + carried.errors).toContain("Intended product: Defend.");
      expect(readdirSync(h.root).filter((n) => n.endsWith(".sealed"))).toHaveLength(1);
    } finally {
      h.restore();
    }
  });

  it.each(["ecs", "eks"] as const)(
    "%s: persists validated licence content on valid setup answers --license and carries it into setup go preview",
    async (hosting) => {
      const h = goAccount(false, false, undefined, hosting, [], {
        dns: "route53-here",
        ...(hosting === "eks" ? { admittedEks: true } : {}),
      });
      try {
        rmSync(answersPath(h.root), { force: true });
        rmSync(join(h.root, "hosting.json"), { force: true });
        const token = defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1));
        const licensePath = join(h.root, "customer.license");
        writeFileSync(licensePath, token, { mode: 0o600 });
        const out: string[] = [];
        const err: string[] = [];
        const args = [
          "setup",
          "answers",
          "--hosting",
          hosting,
          "--region",
          "eu-central-1",
          ...(hosting === "eks" ? ["--cluster", "demo-cluster"] : []),
          "--zone",
          "wardensec.example.com",
          "--where-dns-lives",
          "route53-here",
          "--first-operator-email",
          "you@example.com",
          "--state-retention-days",
          "30",
          "--watch-scope",
          "this-account",
          "--expert",
          "--set",
          "operatorPermissionSets=FixtureAudit",
          "--journal",
          h.root,
          "--license",
          licensePath,
        ];
        const code = await setupDispatch(args, {
          env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example" },
          stdout: (t) => void out.push(t),
          stderr: (t) => void err.push(t),
          exists: () => false,
          isTTY: false,
          now: () => h.now(),
          releaseDir: () => h.release.dir,
        });
        expect(code, err.join("")).toBe(0);
        const savedFile = join(h.root, "setup-license.txt");
        expect(existsSync(savedFile)).toBe(true);
        expect(readFileSync(savedFile, "utf8")).toBe(token.trim());
        // Delete the original --license file so only the persisted journal content can carry into setup go.
        rmSync(licensePath);
        if (hosting === "eks") {
          const prepared = await h.run({ eksAccess: true });
          expect(prepared.code, prepared.errors).toBe(0);
          const accessSha = /setup eks-access --plan-sha ([a-f0-9]{64})/.exec(
            prepared.text.replace(/\\\n */g, ""),
          )?.[1];
          assert(accessSha);
          expect((await h.run({ eksAccess: true, sha: accessSha })).code).toBe(0);
          expect((await h.run({ eksAccess: true, sha: accessSha })).code).toBe(0);
          const waiting = await h.run({ tty: true, view: "compact" });
          const manifestSha = /setup eks-access --plan-sha ([a-f0-9]{64})/.exec(
            (waiting.text + waiting.errors).replace(/\\\n */g, ""),
          )?.[1];
          assert(manifestSha);
          expect((await h.run({ eksAccess: true, sha: manifestSha })).code).toBe(0);
        }
        const preview = await h.run({ tty: true, view: "compact" });
        expect(preview.code, preview.errors).toBe(0);
        const combined = preview.text + preview.errors;
        expect(combined).toContain("Intended product: Defend.");
        expect(combined).not.toContain("License: unlicensed");
      } finally {
        h.restore();
      }
    },
  );

  it("keeps Watch and never promises Defend when --license is passed after words were already drawn without a sealed licence", async () => {
    const h = goAccount(false);
    const runId = "1a".repeat(12);
    try {
      const first = await h.run({ view: "full" });
      expect(first.code, first.errors).toBe(0);
      const path = join(h.root, "customer.license");
      writeFileSync(path, defendTestLicense(ACCOUNT, Date.UTC(2026, 9, 1)), { mode: 0o600 });
      const second = await h.run({ tty: true, view: "compact", parameters: ["--license", path] });
      expect(second.code, second.errors).toBe(0);
      const out = second.text + second.errors;
      expect(out).not.toContain("Intended product: Defend.");
      expect(out).not.toContain("setup words are already drawn");
      expect(out).toContain("cannot be carried");
      expect(readdirSync(h.root).filter((n) => n.endsWith(".sealed"))).toEqual([]);
      const full = await h.run({ view: "full", parameters: ["--license", path] });
      expect(/DefendProduct[^\n]*/.exec(full.text)?.[0] ?? "").toContain("watch");
      const approved = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        runId,
        parameters: ["--license", path],
      });
      expect(approved.code, approved.errors).toBe(GO_RESUME_EXIT);
      const sha = readFileSync(join(h.root, `go-${runId}.plan-sha`), "utf8").trim();
      const rest = await h.run({ plain: true, sha, installer: true, runId, parameters: ["--license", path] });
      expect(rest.code, rest.errors).toBe(0);
      expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.DefendProduct).toBe("watch");
    } finally {
      h.restore();
    }
  }, 240_000);

  it("refuses cleanly and journals no commitment when the setup words file cannot be written", async () => {
    const h = goAccount(false);
    try {
      const target = join(h.root, "no-such-dir", "words.txt");
      const first = await h.run({
        tty: true,
        view: "compact",
        approve: true,
        parameters: ["--setup-words-file", target],
      });
      expect(first.code).toBe(65);
      expect(first.errors).toContain("SETUP_WORDS_UNWRITABLE");
      expect(existsSync(join(h.root, "journal.ndjson")) ? h.journal() : "").not.toContain("setup code drawn");
      expect(existsSync(join(h.root, "founding-receipt.pending"))).toBe(false);
      expect(readdirSync(h.root).filter((n) => n.startsWith("setup-words-"))).toEqual([]);
      const next = await h.run({ view: "full" });
      expect(next.code, next.errors).toBe(0);
      expect(next.text).toContain("Your setup words are saved privately at ");
    } finally {
      h.restore();
    }
  }, 240_000);

  it("draws setup words privately on the compact non-terminal agent path so the hash run proceeds", async () => {
    const h = goAccount(false);
    try {
      const first = await h.run({ view: "compact" });
      const files = readdirSync(h.root).filter((n) => n.startsWith("setup-words-"));
      const approve = /setup go --to \S+ --plan-sha ([0-9a-f]{64})/.exec(first.text)?.[1];
      const next = approve === undefined ? undefined : await h.run({ view: "compact", sha: approve });
      expect(first.code, first.errors).toBe(0);
      expect(files).toHaveLength(1);
      expect(first.text).toContain("Your setup words are saved privately at ");
      expect(approve).toBeDefined();
      expect(next?.errors ?? "").not.toContain("no setup words are drawn yet");
    } finally {
      h.restore();
    }
  }, 240_000);
});

it("carries saved small capacity and both IAM installers through protected ECS approval", async () => {
  const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true });
  try {
    h.useIamUser(0);
    const secondInstallerArn = `arn:aws:iam::${ACCOUNT}:user/team/second`;
    h.wrapRead("iam:ListUsers", () => () => ({
      Users: [{ Arn: secondInstallerArn, UserName: "second", Path: "/team/" }],
      IsTruncated: false,
    }));
    writeFileSync(
      answersPath(h.root),
      JSON.stringify({ ...JSON.parse(h.answers()), footprintSize: "small", secondInstallerArn }),
    );
    const conflict = await h.run({ tty: true, parameters: ["--parameter", "FootprintSize=standard"] });
    expect(conflict.code).toBe(65);
    expect(conflict.errors).toContain("differs from saved ECS capacity");
    const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${"4b".repeat(12)}:plan` });
    expect(plan.code, plan.errors).toBe(74);
    expect(plan.text).toContain("ECS capacity: small");
    expect(plan.text.replace(/\s+/g, " ")).toContain(
      `only arn:aws:iam::${ACCOUNT}:user/owner and ${secondInstallerArn} can assume`,
    );
    expect(h.estate.stacks.size).toBe(0);
  } finally {
    h.restore();
  }
});

it.each(["shared answers", "reversed", "different pair", "single user", "wrong mode"])(
  "setup go checks the live base before second-user takeover (%s)",
  async (mode) => {
    const h = goAccount(false, false, undefined, "ecs", [], { dns: "route53-here", protected: true });
    try {
      h.useIamUser(0);
      const first = `arn:aws:iam::${ACCOUNT}:user/owner`;
      const second = `arn:aws:iam::${ACCOUNT}:user/team/second`;
      const ok = mode === "shared answers" || mode === "reversed";
      h.wrapRead("iam:ListUsers", () => () => ({
        Users: [
          { Arn: first, UserName: "owner", Path: "/" },
          { Arn: second, UserName: "second", Path: "/team/" },
        ],
        IsTruncated: false,
      }));
      const secondInstallerArn = mode === "shared answers" ? second : first;
      writeFileSync(answersPath(h.root), JSON.stringify({ ...JSON.parse(h.answers()), secondInstallerArn }));
      const principals =
        mode === "single user" ? first : [first, mode === "different pair" ? second + "x" : second].join(",");
      if (ok) {
        const id = "5a".repeat(12);
        writeFileSync(answersPath(h.root), JSON.stringify({ ...JSON.parse(h.answers()), secondInstallerArn: second }));
        const primary = await h.run({ tty: true, view: "compact", approve: true, runId: `${id}:plan` });
        expect(primary.code, primary.errors).toBe(74);
        const receipt = join(h.root, `go-${id}.sha`);
        const initial = readFileSync(receipt, "utf8");
        const [sha, seconds] = initial.trim().split(" ");
        assert(sha);
        writeFileSync(receipt, initial.replace("mfa=renew", "mfa=none"));
        const end = h.now() + Number(seconds) * 1000;
        const bootstrap = await h.run({
          sha,
          runId: `${id}:${end / 1000}`,
          expires: new Date(end).toISOString(),
          mfa: true,
        });
        expect(bootstrap.code, bootstrap.errors).toBe(GO_RESUME_EXIT);
        expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallerPrincipals).toBe(principals);
        if (mode === "reversed")
          writeFileSync(answersPath(h.root), JSON.stringify({ ...JSON.parse(h.answers()), secondInstallerArn: first }));
      } else
        h.estate.stacks.set(STACK_NAMES.base, {
          status: "CREATE_COMPLETE",
          parameters: {
            InstallId: "abcd2345",
            Hosting: "ecs",
            InstallerTrust: mode === "wrong mode" ? "role" : "iam-user-mfa",
            InstallerMfaWindow: "3600",
            InstallerPrincipals: principals,
            OperatorRoles: "existing",
          },
          outputs: { InstallId: "abcd2345", ReleaseBucketName: `wardensec-release-${ACCOUNT}-abcd2345` },
        });
      h.executionIdentity(() => ({ Account: ACCOUNT, Arn: second }));
      const plan = await h.run({ tty: true, view: "compact", approve: true, runId: `${"6b".repeat(12)}:plan` });
      expect(plan.code, plan.errors).toBe(ok ? 74 : 65);
      if (ok) {
        expect(plan.text.replace(/\s+/g, " ")).toContain(`only ${first} and ${second} can assume`);
        const [sha] = readFileSync(join(h.root, `go-${"6b".repeat(12)}.sha`), "utf8").split(" ");
        expect(JSON.parse(readFileSync(join(h.root, `go-${sha}.foundation-trust`), "utf8"))).toMatchObject({
          principalArn: second,
          InstallerPrincipals: principals,
        });
      } else
        expect(plan.errors).toContain(
          "The existing base stack has different installer trust. An account administrator must review it",
        );
      expect(h.estate.stacks.get(STACK_NAMES.base)?.parameters.InstallerPrincipals).toBe(principals);
    } finally {
      h.restore();
    }
  },
);
