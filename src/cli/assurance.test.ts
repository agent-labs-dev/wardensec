import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { createObsLogger } from "../log.js";
import { UsageError } from "../model/errors.js";
import { baselineFacts } from "../posture/__fixtures__/posture.js";
import { encodePosture, POSTURE_MAX_AGE_MS } from "../posture/store.js";
import { parseArgv } from "./args.js";
import { assuranceCommand, assuranceCommandWith } from "./assurance.js";
import { COMMANDS } from "./commands.js";

// `warden assurance` prints the panel as text: every row's sentence and step up, drifted rows first. It exits 0
// when the panel was read and 1 when it was not, so a script never takes "not read" for "as signed".

const log = createObsLogger({ level: "silent" });

async function run(read?: () => Promise<unknown>) {
  const out: string[] = [];
  const err: string[] = [];
  const handler = read === undefined ? assuranceCommand : assuranceCommandWith({ read });
  const r = await handler({
    command: parseArgv(["assurance"]),
    log,
    env: {},
    stdout: (t) => void out.push(t),
    stderr: (t) => void err.push(t),
  });
  return { code: r.kind === "exit" ? r.code : -1, text: out.join(""), err: err.join("") };
}

describe("warden assurance", () => {
  it("parses as one word and refuses arguments", () => {
    expect(parseArgv(["assurance"])).toEqual({ name: "assurance" });
    expect(() => parseArgv(["assurance", "now"])).toThrow(UsageError);
    expect(COMMANDS.assurance).toBe(assuranceCommand);
  });

  it("prints every row with its sentence and step up, and exits 0", async () => {
    const r = await run(async () => baselineFacts());
    expect(r.code).toBe(0);
    expect(r.err).toBe("");
    expect(r.text.startsWith("Every row is as signed.\n")).toBe(true);
    expect(r.text).toContain("Ana: synced passkey.");
    expect(r.text).toContain("Step up: Add a spare passkey");
    expect(r.text).toContain("remove Warden and reinstall it");
    expect(r.text).not.toContain("seven-day recovery");
    expect(r.text).toContain("Installer sign-in");
  });

  it("names drifted rows first", async () => {
    const r = await run(async () => baselineFacts({ records: { locked: false } }));
    expect(r.text.split("\n")[0]).toBe("1 row departed from what was signed: Records kept.");
  });

  it("stops on stderr and exits 1 with no reader, a throw or a malformed answer", async () => {
    for (const read of [undefined, () => Promise.reject(new Error("x")), async () => ({ nope: 1 })]) {
      const r = await run(read);
      expect(r.code).toBe(1);
      expect(r.text).toBe("");
      expect(r.err).toBe(
        [
          "COMMAND_FAILED: Warden could not read how this install is set up.",
          "The scheduled check stores this. On a new install, wait for the first one.",
          "Next:",
          "  warden assurance",
          "",
        ].join("\n"),
      );
    }
  });

  it("propagates AWS session and IAM refusals to dispatch instead of printing not read", async () => {
    for (const name of ["ExpiredToken", "InvalidAccessKeyId", "AccessDenied"]) {
      const err = Object.assign(new Error(name), { name, $metadata: { httpStatusCode: 403 } });
      await expect(run(() => Promise.reject(err))).rejects.toBe(err);
    }
  });
});

describe("the panel the run wrote", () => {
  it("names the rows that were not read, and does not say every row is as signed", async () => {
    const r = await run(async () =>
      baselineFacts({ defend_code: null, node: { signed_dedicated: null, live_dedicated: null } }),
    );
    expect(r.code).toBe(0);
    const lines = r.text.split("\n");
    expect(lines[0]).toBe("No row that was read departed from what was signed.");
    expect(lines[1]).toBe("2 rows not read: Who can change Defend's code, Scanner nodes.");
    expect(r.text).toContain("Who can change Defend's code (not read)");
    expect(r.text).not.toContain("Every row is as signed");
  });

  it("reads the object the persist step wrote from the install's state bucket, with the caller's own session", async () => {
    const key = "wardensec/wardensec/posture/assurance.json";
    // The command builds its client from the process environment, as the CLI does: give it keys so it asks no one.
    vi.stubEnv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE0000000000");
    vi.stubEnv("AWS_SECRET_ACCESS_KEY", "secret");
    const s3 = mockClient(S3Client);
    const stored = new Map<string, Uint8Array>();
    s3.on(GetObjectCommand).callsFake((input: { Key?: string }) => {
      const bytes = stored.get(input.Key ?? "");
      if (bytes === undefined) throw Object.assign(new Error("NoSuchKey"), { name: "NoSuchKey" });
      return { Body: { transformToByteArray: () => Promise.resolve(bytes) }, ContentLength: bytes.byteLength };
    });
    try {
      const config = {
        config: { instance_id: "wardensec", state: { bucket: "wardensec-state-123456789012-abcdefgh" } },
      } as never;
      const go = async () => {
        const out: string[] = [];
        const r = await assuranceCommand({
          command: parseArgv(["assurance"]),
          log,
          env: { AWS_REGION: "us-east-1" },
          config,
          stdout: (t) => void out.push(t),
          stderr: () => undefined,
        });
        return { code: r.kind === "exit" ? r.code : -1, text: out.join("") };
      };
      expect((await go()).code).toBe(1);
      stored.set(
        key,
        encodePosture({ run_id: "01JAAAAAAAAAAAAAAAAAAAAAAA", at_ms: Date.now(), facts: baselineFacts() }),
      );
      const read = await go();
      expect(read.code).toBe(0);
      expect(read.text.startsWith("Every row is as signed.\n")).toBe(true);
      // An object older than the runs keep it fresh is not a panel anyone vouches for.
      stored.set(
        key,
        encodePosture({
          run_id: "01JAAAAAAAAAAAAAAAAAAAAAAA",
          at_ms: Date.now() - POSTURE_MAX_AGE_MS - 60_000,
          facts: baselineFacts(),
        }),
      );
      expect((await go()).code).toBe(1);
    } finally {
      s3.restore();
      vi.unstubAllEnvs();
    }
  });
});
