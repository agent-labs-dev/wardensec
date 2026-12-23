import { expect, it, vi } from "vitest";
import { recordingAws, sha256, verifiedWith } from "./__fixtures__/verified.js";
import { moveRefusalLines, type PlanAnswer, type UpgradePort } from "./upgrade.js";
import { planUpgradeHub } from "./upgrade-hub.js";

async function preview(reply: "release" | "template" | "parameters" | "changes" | "no reason") {
  const name = "wardensec-hub.yaml";
  const release = verifiedWith({ [name]: { bytes: Buffer.from("Resources: {}\n"), canon_sha256: "b".repeat(64) } });
  const file = release.text.files.find((f) => f.name === name);
  const canon = release.text.canon.find((f) => f.name === name);
  if (!file || !canon) throw new Error("missing hub fixture");
  const installId = "abcd2345";
  const aws = recordingAws({
    "cloudformation:DescribeStacks": () => ({
      Stacks: [
        {
          StackId: "arn:aws:cloudformation:eu-west-1:123456789012:stack/wardensec-hub/fixture",
          StackName: "wardensec-hub",
          StackStatus: "UPDATE_COMPLETE",
          CreationTime: new Date(0),
          Parameters: [
            { ParameterKey: "InstallId", ParameterValue: installId },
            { ParameterKey: "Hosting", ParameterValue: "ecs" },
          ],
        },
      ],
    }),
    "cloudformation:GetTemplate": () => ({ TemplateBody: "Resources: {Old: {}}\n" }),
  });
  const response: PlanAnswer =
    reply === "no reason"
      ? { ok: false, refusals: [] }
      : {
          ok: true,
          plan: {
            plan_sha256: "1".repeat(64),
            changed: true,
            executable: true,
            needs: [],
            blockers: [],
            card: [],
            grants: "none",
            scanner_only: false,
            stackBinding: {
              release: reply === "release" ? "e".repeat(64) : release.release_sha256,
              template: reply === "template" ? "f".repeat(64) : file.sha256,
              parameters: { InstallId: sha256(installId), Hosting: sha256(reply === "parameters" ? "eks" : "ecs") },
              changes: [
                reply === "changes"
                  ? "Remove DeadmanAlarm (AWS::CloudWatch::Alarm), replacement False"
                  : "Modify DeadmanAlarm (AWS::CloudWatch::Alarm), replacement False",
              ],
            },
          },
        };
  const planStack = vi.fn(() => Promise.resolve(response));
  const lines: string[] = [];
  const result = await planUpgradeHub({
    hub: { aws, installId, file, canon },
    reads: aws,
    hosting: "ecs",
    planOnly: true,
    release,
    gate: {
      port: { planStack } as unknown as UpgradePort,
      target: { version: release.text.release, release_sha256: release.release_sha256, seq: 1, rollback_floor: 0 },
      consoleLink: () => "",
    },
    io: {
      out: (rows) => lines.push(...rows),
      approve: () => Promise.reject(new Error("unexpected approval")),
      now: () => 0,
      sleep: () => Promise.resolve(),
      consoleLink: () => "",
    },
  });
  expect(result).toBeNull();
  expect(planStack).toHaveBeenCalledExactlyOnceWith("hub", release.release_sha256, true);
  return lines.join(" ");
}

it.each(["release", "template", "parameters", "changes"] as const)(
  "names the local hub %s mismatch without blaming a blank service reply",
  async (reason) => {
    const text = await preview(reason);
    expect(text).not.toMatch(/gave no reason|Check the running version/);
    expect(text).toContain("HUB_PLAN_UNVERIFIED");
    expect(text.toLowerCase()).toContain(reason);
  },
);

it("keeps the fallback when the service really supplied no refusal detail", async () => {
  expect(await preview("no reason")).toContain("gave no reason");
});

it.each(["upgrade", "rollback"] as const)(
  "keeps %s failure details on one line and points to the actual ledger",
  (move) => {
    const lines = moveRefusalLines(
      move,
      "v1.1.0",
      [{ code: "GATE_FOLD_DEGRADED", detail: "read\u202e failed\u200b\ncheck\u001b" }],
      "plan",
    );
    expect(lines[0]).toContain("failed");
    expect(lines[0]).not.toMatch(/[\p{Cc}\p{Cf}]/u);
    expect(lines.join(" ")).toContain("Install › Health and Runs › Ledger");
  },
);
