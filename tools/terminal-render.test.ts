import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { formatStop } from "../src/cli/stop-format.js";
import { wrapLines } from "../src/cli/terminal.js";
import { EKS_OPERATOR_STEPS } from "../src/console/__fixtures__/eks-only-sentences.js";
import { STOP_CLASSES, type StopCode } from "../src/model/exit.js";
import { ecsReleaseCatalogue } from "../src/setup/__fixtures__/ecs-catalogue.js";
import { Answers } from "../src/setup/answers.js";
import { regionalAuditIntent } from "../src/setup/audit-regions.js";
import { bindCatalogue, CatalogueFile } from "../src/setup/catalogue.js";
import { CREDENTIALS_PKG } from "../src/setup/credentials.js";
import { deferredNotice } from "../src/setup/deferred-words.js";
import { setupDispatch } from "../src/setup/dispatch.js";
import { buildWholePlan, wholePlanSha256 } from "../src/setup/go.js";
import { catalogueFor, type HostingKind } from "../src/setup/hosting-view.js";
import { actPromptLines, actPromptQuestion, performedWalkPrompt } from "../src/setup/interactive.js";
import { goSummaryLines, renderApprovalScreen, renderPlanSummary } from "../src/setup/plan-summary.js";
import { sessionCard } from "../src/setup/session-card.js";
import { templateResources } from "../src/setup/template-intent.js";
import { planLines, walkOf } from "../src/setup/walk.js";
import { parseTemplate } from "./cfn.js";

const COLS = 80;
const INTERNAL_STEP_ID_RE = /\b(?:A0\d|A1\d|R\d{1,2})e?\b/;
const URL_OR_ARN_TOKEN_RE = /(?:https?:\/\/|arn:aws|sha256:|[0-9a-f]{32,})/;

function stripAnsi(s: string): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: Virtual terminal buffer strips ANSI CSI escapes.
  return s.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "");
}

function assert80ColBuffer(screen: string, label: string): string[] {
  const lines = stripAnsi(screen).split("\n");
  for (const [i, line] of lines.entries()) {
    // Allow unbreakable URLs/ARNs/hashes on their own line; every ordinary line stays <= 80 visible columns.
    if (URL_OR_ARN_TOKEN_RE.test(line.trim()) && !line.trim().includes(" ")) continue;
    expect(line.length, `${label} line ${i + 1} (${line.length} cols > ${COLS}): "${line}"`).toBeLessThanOrEqual(COLS);
  }
  expect(screen, `${label}: no undefined/NaN/empty colon`).not.toMatch(
    /\bundefined\b|\bNaN\b|\[object Object\]|:\s*\./,
  );
  return lines;
}

function buildPlanFixture(hosting: HostingKind) {
  const account = "123456789012";
  const region = "us-east-1";
  const bound = bindCatalogue(CatalogueFile.parse(ecsReleaseCatalogue), { account, region });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  const catalogue = catalogueFor(bound.catalogue, hosting);
  const draft = Answers.parse({
    v: 2,
    region,
    zone: "security.example.com",
    cluster: "workloads",
    whereDnsLives: "elsewhere",
    firstOperatorEmail: "owner@example.com",
    watchScope: "this-account",
    stateRetentionDays: "30",
  });
  const answers = hosting === "ecs" ? { ...draft, cluster: "" } : draft;
  const digest = "a".repeat(64);
  const base = buildWholePlan({
    account,
    region,
    hosting,
    catalogue,
    answers,
    organizationId: "",
    capabilitiesSha256: digest,
    releaseSha256: digest,
    commitment: digest,
    typed: {},
    performed: {},
    performedDerived: {},
    releaseBackedWindow: true,
    regionalAudit: regionalAuditIntent({
      enabled: [region, "us-west-2", "eu-west-1"],
      optedOut: [],
      home: region,
      account,
      partition: "aws",
      templateSha256: digest,
    }),
  });
  const plan = {
    ...base,
    acts: base.acts.map((act) => {
      const template = catalogue.templates.get(act.id);
      if (template === undefined) return act;
      const bytes = readFileSync(`infra/cloudformation/${template.file}`);
      const document = parseTemplate(bytes.toString("utf8"));
      const inputs = { ...act.committed };
      for (const [name, spec] of Object.entries((document.Parameters ?? {}) as Record<string, { Default?: unknown }>)) {
        if (inputs[name] === undefined) inputs[name] = spec.Default === undefined ? "example" : String(spec.Default);
      }
      return {
        ...act,
        creation: templateResources(bytes, inputs, { region, account, partition: "aws" }),
      };
    }),
  };
  return { catalogue, plan };
}

describe("terminal 80-column render guard", () => {
  it("renders whoami and sessionCard within 80 columns and without internal step or check ids", async () => {
    const out: string[] = [];
    const err: string[] = [];
    const now = Date.parse("2026-09-12T11:11:00Z");
    const session = {
      region: "eu-central-1",
      profile: "example-mfa",
      expiresAt: new Date("2026-09-12T14:52:00Z"),
      recordedExpiry: null,
      auth: "unknown" as const,
      credentials: { accessKeyId: "WDSTEXAMPLE000000000", secretAccessKey: "x", sessionToken: "y" },
    };
    const card = sessionCard({
      columns: COLS,
      session,
      arn: "arn:aws:sts::123456789012:assumed-role/Admin/ops",
      account: "123456789012",
      now,
      env: { AWS_REGION: "eu-central-1" },
    });
    assert80ColBuffer(card, "sessionCard");
    expect(card, "sessionCard must not leak internal step/check ids").not.toMatch(INTERNAL_STEP_ID_RE);

    const arn = "arn:aws:sts::123456789012:assumed-role/Admin/ops";
    const account = "123456789012";
    const code = await setupDispatch(["setup", "whoami"], {
      env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa", COLUMNS: String(COLS) },
      now: () => now,
      exists: () => false,
      isTTY: true,
      stdoutIsTTY: true,
      stdoutColumns: () => COLS,
      stdout: (s: string) => void out.push(s),
      stderr: (s: string) => void err.push(s),
      loader: (pkg: string) => {
        if (pkg === CREDENTIALS_PKG) {
          return Promise.resolve({
            fromNodeProviderChain: () => () => Promise.resolve({ expiration: session.expiresAt }),
          });
        }
        if (pkg === "@aws-sdk/client-sts") {
          class GetCallerIdentityCommand {
            constructor(readonly input: unknown) {}
          }
          class STSClient {
            send() {
              return Promise.resolve({ Arn: arn, Account: account });
            }
          }
          return Promise.resolve({ STSClient, GetCallerIdentityCommand });
        }
        return Promise.reject(new Error(`unexpected pkg ${pkg}`));
      },
      files: {
        exists: () => false,
        read: () => null,
        write: () => undefined,
        append: () => undefined,
        mkdir: () => undefined,
      },
    } as never);
    expect(code, err.join("")).toBe(0);
    const rendered = out.join("");
    assert80ColBuffer(rendered, "setup whoami");
    expect(rendered, "whoami default output must not leak internal step/check ids").not.toMatch(INTERNAL_STEP_ID_RE);
  });

  it.each(["ecs", "eks"] as const)(
    "renders %s setup plan summary (<=150 lines) and go approval (<=50 lines, prompt in first 20) at 80 cols with zero internal ids",
    (hosting) => {
      const { plan } = buildPlanFixture(hosting);
      const short = wholePlanSha256(plan).slice(0, 8);

      const summary = wrapLines(renderPlanSummary(plan, hosting), COLS).join("\n");
      const summaryLines = assert80ColBuffer(summary, `plan summary (${hosting})`);
      expect(summaryLines.length, `plan summary (${hosting}) <= 150 lines`).toBeLessThanOrEqual(150);
      expect(summary, `plan summary (${hosting}) must not leak internal step/check ids`).not.toMatch(
        INTERNAL_STEP_ID_RE,
      );

      const approval = wrapLines(
        renderApprovalScreen(plan, hosting, {
          filePath: `plan-${short}.txt`,
          window: "for up to 1 hour",
        }),
        COLS,
      ).join("\n");
      const approvalLines = assert80ColBuffer(approval, `go approval (${hosting})`);
      expect(approvalLines.length, `go approval (${hosting}) <= 50 lines`).toBeLessThanOrEqual(50);
      const questionIdx = approvalLines.findIndex((l) => l.includes(`Approve: type ${short}`));
      expect(questionIdx, `approval prompt present (${hosting})`).toBeGreaterThanOrEqual(0);
      expect(questionIdx, `approval prompt in first 20 lines (${hosting})`).toBeLessThan(20);
      expect(approval, `go approval (${hosting}) must not leak internal step/check ids`).not.toMatch(
        INTERNAL_STEP_ID_RE,
      );

      const goSummary = wrapLines(goSummaryLines(plan), COLS).join("\n");
      assert80ColBuffer(goSummary, `go summary (${hosting})`);
      expect(goSummary, `go summary (${hosting}) must not leak internal step/check ids`).not.toMatch(
        INTERNAL_STEP_ID_RE,
      );
    },
  );

  it.each(["ecs", "eks"] as const)(
    "renders %s setup walk concise view and deferred notices at 80 cols without internal ids or other-hosting leaks",
    async (hosting) => {
      const { catalogue } = buildPlanFixture(hosting);
      const firstId = catalogue.acts[0]?.id;
      const walk = walkOf({
        catalogue,
        survey: {
          states: new Map(catalogue.acts.map((a) => [a.id, "pending"])),
          verdicts: new Map(),
          cursor: { next: firstId ?? null, done: [], blocked: [] },
        },
        stacks: new Map(),
        skipped: new Set(),
      });
      const rendered = planLines(walk, catalogue, null, [], { columns: COLS, concise: true }).join("\n");
      assert80ColBuffer(rendered, `walk concise (${hosting})`);
      expect(rendered, `walk concise (${hosting}) must not leak internal step/check ids`).not.toMatch(
        INTERNAL_STEP_ID_RE,
      );
      if (hosting === "ecs") {
        expect(rendered).not.toMatch(/\bEKS\b|kubectl|node group/i);
      }

      const deferred = wrapLines([deferredNotice(hosting, "R9", "waiting", false)], COLS).join("\n");
      assert80ColBuffer(deferred, `deferred notice (${hosting})`);
      expect(deferred, `deferred notice (${hosting}) must not leak R9`).not.toMatch(INTERNAL_STEP_ID_RE);

      // Default (non-verbose) walk prompts and typed confirmations translate internal step ids into plain "approve".
      for (const act of catalogue.acts) {
        const promptLines = actPromptLines(act, { columns: COLS, verbose: false, local: false }).join("\n");
        assert80ColBuffer(promptLines, `act prompt ${act.id} (${hosting})`);
        expect(promptLines, `default prompt for ${act.id} must not leak internal id`).not.toMatch(INTERNAL_STEP_ID_RE);
        const q = actPromptQuestion(act, { columns: COLS, verbose: false, local: false });
        if (hosting === "ecs") expect(`${promptLines} ${q}`, act.id).not.toMatch(EKS_OPERATOR_STEPS);
        expect(q, `default question for ${act.id} must not leak internal id`).not.toMatch(INTERNAL_STEP_ID_RE);

        const asked: string[] = [];
        const wrapped = performedWalkPrompt(
          {
            ask: (question: string) => {
              asked.push(question);
              return Promise.resolve("approve");
            },
            close: () => undefined,
          },
          act,
          false,
          () => undefined,
          () => undefined,
        );
        const translated = await wrapped.prompt.ask(`Type ${act.id} to apply this change, anything else to stop: `);
        expect(translated).toBe(act.id);
        expect(asked.length).toBe(1);
        expect(asked[0], `default confirmation for ${act.id} must not leak internal id`).not.toMatch(
          INTERNAL_STEP_ID_RE,
        );
        expect(asked[0]).toContain("Type approve to ");
      }
    },
  );

  it("renders every catalogued stop code cleanly within 80 columns and without undefined or empty detail slots", () => {
    const codes = Object.keys(STOP_CLASSES) as StopCode[];
    expect(codes.length).toBeGreaterThan(20);
    for (const code of codes) {
      const formatted = formatStop(
        {
          code,
          cause: "The step could not complete because the prerequisite check did not confirm.",
          detail: ["Inspect the current state and verify your AWS session before retrying."],
          next: "warden setup plan",
        },
        COLS,
      );
      const screen = formatted.lines.join("\n");
      assert80ColBuffer(screen, `stop ${code}`);
    }
  });
});
