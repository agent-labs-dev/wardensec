import { describe, expect, it } from "vitest";
import { FootprintReadError } from "../footprint/read.js";
import { ProgressWriteError } from "../footprint/uninstall-progress-write.js";
import { CREDS, Fake, jsonAnswer, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { UninstallGateUnread, uninstallGate } from "./uninstall-gate.js";
import { UNINSTALL_INSTALLER_UNREAD } from "./uninstall-words.js";

const ACCOUNT = "123456789012";
const CALLER = `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/caller-session`;
const NOW = Date.parse("2026-12-10T09:00:00Z");
const error = (code: string, status: number) =>
  xmlAnswer(
    `<ErrorResponse><Error><Code>${code}</Code><Message>fixture refusal</Message></Error></ErrorResponse>`,
    status,
  );
const assumed = (identity: string) =>
  xmlAnswer(`<AssumeRoleResponse><AssumeRoleResult>
  <AssumedRoleUser><Arn>arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Installer/fixture</Arn>
  <AssumedRoleId>AROAEXAMPLE:fixture</AssumedRoleId></AssumedRoleUser>
  <Credentials><AccessKeyId>${CREDS.accessKeyId}</AccessKeyId><SecretAccessKey>${CREDS.secretAccessKey}</SecretAccessKey>
  <SessionToken>${CREDS.sessionToken}</SessionToken><Expiration>2026-12-10T10:00:00Z</Expiration></Credentials>
  <SourceIdentity>${identity}</SourceIdentity></AssumeRoleResult></AssumeRoleResponse>`);

function gate(fake: Fake, operation: "inventory" | "uninstall", caller = CALLER) {
  return uninstallGate(
    {
      account: ACCOUNT,
      partition: "aws",
      region: "eu-central-1",
      credentials: CREDS,
      caller,
      now: () => NOW,
      transport: fake.transport,
    },
    "abcd2345",
    operation,
    `wardensec-authority-${ACCOUNT}-abcd2345-g01`,
  );
}

function installer(fake: Fake, caller = CALLER) {
  return gate(fake, "uninstall", caller).authority;
}

describe("retire storage errors on the Lambda wire", () => {
  function refusal(code: string, storeCode?: string) {
    return new Fake((_req, n) =>
      n === 0 ? assumed("caller-session") : jsonAnswer({ ok: false, code, storeCode }, 200, "application/json"),
    );
  }

  it.each(["list", "get"])("keeps the footprint %s error and its storage code", async (action) => {
    const wire = refusal("RETIRE_UNINSTALL_UNREAD", "AccessDenied");
    const { inventory } = gate(wire, "inventory");
    const result =
      action === "list"
        ? inventory.listKeys("wardensec/abcd2345")
        : inventory.getBytes("wardensec/abcd2345/inventory.json");
    await expect(result).rejects.toBeInstanceOf(FootprintReadError);
    await expect(result).rejects.toThrow(action === "list" ? /ListBucket.*AccessDenied/ : /GetObject.*AccessDenied/);
    expect(wire.requests[1]?.queryString).toBe("Qualifier=uninstall");
  });

  it("keeps a confirmed progress write failure distinct from an unreadable reply", async () => {
    const write = (code: string, storeCode?: string) =>
      gate(refusal(code, storeCode), "uninstall").writeProgress("a".repeat(64), "uninstall/progress", "{}");
    const failure = write("RETIRE_PROGRESS_WRITE_FAILED", "SlowDown");
    await expect(failure).rejects.toBeInstanceOf(ProgressWriteError);
    await expect(failure).rejects.toThrow(/SlowDown/);
    await expect(write("RETIRE_PROGRESS_WRITE_FAILED")).rejects.toBeInstanceOf(UninstallGateUnread);
    await expect(write("RETIRE_PROGRESS_WRITE_FAILED", "bad code")).rejects.toBeInstanceOf(UninstallGateUnread);
    await expect(write("RETIRE_PROOF_CONFLICT")).rejects.toMatchObject({ code: "RETIRE_PROOF_CONFLICT" });
  });
});

describe("uninstall source identity", () => {
  it("preserves the caller's inherited source identity", async () => {
    const fake = new Fake((req) =>
      new URLSearchParams(req.body.toString()).has("SourceIdentity")
        ? error("ValidationError", 400)
        : assumed("identity-from-the-first-role"),
    );
    await expect(installer(fake).credentials()).resolves.toMatchObject({ accessKeyId: CREDS.accessKeyId });
    expect(fake.operations()).toEqual(["AssumeRole"]);
    expect(fake.form().has("SourceIdentity")).toBe(false);
  });

  it("retries an assumed role's denial with the caller name and the same restricted policy", async () => {
    const fake = new Fake((_req, n) => (n === 0 ? error("AccessDenied", 403) : assumed("caller-session")));
    await expect(installer(fake).credentials()).resolves.toMatchObject({ accessKeyId: CREDS.accessKeyId });
    expect(fake.operations()).toEqual(["AssumeRole", "AssumeRole"]);
    const first = fake.form(0);
    const second = fake.form(1);
    expect(first.has("SourceIdentity")).toBe(false);
    expect(second.get("SourceIdentity")).toBe("caller-session");
    second.delete("SourceIdentity");
    expect(second.toString()).toBe(first.toString());
  });

  it("still sends an IAM user's identity on the first request", async () => {
    const fake = new Fake(() => assumed("jane"));
    await installer(fake, `arn:aws:iam::${ACCOUNT}:user/jane`).credentials();
    expect(fake.operations()).toEqual(["AssumeRole"]);
    expect(fake.form().get("SourceIdentity")).toBe("jane");
  });

  it("does not retry a validation failure", async () => {
    const fake = new Fake(() => error("ValidationError", 400));
    await expect(installer(fake).credentials()).rejects.toThrow(UNINSTALL_INSTALLER_UNREAD);
    expect(fake.operations()).toEqual(["AssumeRole"]);
  });

  it("keeps the first denial when the caller-name retry also fails", async () => {
    const fake = new Fake((_req, n) => (n === 0 ? error("AccessDenied", 403) : error("ValidationError", 400)));
    await expect(installer(fake).credentials()).rejects.toMatchObject({
      message: UNINSTALL_INSTALLER_UNREAD,
      cause: expect.objectContaining({ code: "AccessDenied" }),
    });
    expect(fake.operations()).toEqual(["AssumeRole", "AssumeRole"]);
  });
});
