import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SECRET_WORD } from "../console/review.js";
import { CONSOLE_SECRETS, ConsoleSecret, DecisionBody, SecretStage } from "./decision.js";

const base = {
  v: 1,
  instance_id: "wardensec",
  created: "2026-09-12T09:58:00.000Z",
  actor: "alice@example.com",
  nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
  note: "stage the model key",
  kind: "secret_stage",
};
const stage = (secret: string) => ({ secret, value_id: "Z".repeat(43), fingerprint: "a1b2c3d4" });

const src = (p: string) => readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");

describe("a console secret is the model key alone", () => {
  it("lists one secret kind", () => {
    expect([...CONSOLE_SECRETS]).toEqual(["model_key"]);
    expect(ConsoleSecret.safeParse("slack_token").success).toBe(false);
  });

  it("refuses a secret.stage body that names the Slack bot token, and reads one for the model key", () => {
    expect(SecretStage.safeParse(stage("slack_token")).success).toBe(false);
    expect(DecisionBody.safeParse({ ...base, secret: stage("slack_token") }).success).toBe(false);
    expect(DecisionBody.safeParse({ ...base, secret: stage("model_key") }).success).toBe(true);
  });

  it("has a word for every console secret and none for a removed one", () => {
    expect(Object.keys(SECRET_WORD).sort()).toEqual([...CONSOLE_SECRETS].sort());
    for (const p of ["src/signer/page.ts", "src/render/layouts.ts", "src/console/review.ts", "src/model/manifest.ts"]) {
      expect(src(p), p).not.toMatch(/slack_token|Slack bot token/);
    }
  });

  it("keeps the Slack-token redaction and canary detectors, and says why", () => {
    expect(src("src/log.ts")).toContain("./redact/log-text.js");
    expect(src("src/redact/log-text.ts")).toMatch(/REDACTED:slack_token/);
    expect(src("src/redact/redact.ts")).toMatch(/"slack_token"/);
    expect(src("src/llm/canary.ts")).toMatch(/detector: "slack_token"/);
    expect(src("src/redact/redact.ts")).toMatch(/Slack shapes stay[\s\S]*whatever channels exist/);
  });
});
