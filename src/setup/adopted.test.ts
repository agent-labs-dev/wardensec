import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { ADOPTED_HEADER, adoptedRecord, recordAdoption } from "./adopted.js";
import type { ReleaseRef, UpgradeStatus } from "./upgrade.js";

// (H14): the estate binding, estate/<install id>/adopted, written from the gate's status after every command that
// reached the gate, in the shape launcher/warden's wd_adopted_record reads.

const R: ReleaseRef = { release_sha256: "a".repeat(64), version: "v1.2.0", seq: 4, rollback_floor: 0 };
const NOW = Date.parse("2026-10-20T09:00:00.000Z");
const status = (over: Partial<UpgradeStatus> = {}): UpgradeStatus => ({
  mode: "post_genesis",
  running: [{ component: "scanner", release: R }],
  adopted: R,
  adoptions: [],
  stacks: [],
  rollout: "settled",
  install_id: "abcdefgh",
  ...over,
});

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const estate = () => {
  const d = makeTempDir("wd-adopted-");
  dirs.push(d);
  return d;
};

describe("the estate binding (H14)", () => {
  it("records the binding adoption by name and release.txt hash, in the launcher's record grammar", async () => {
    const dir = estate();
    expect(await recordAdoption(() => Promise.resolve(status()), dir, NOW)).toBe(true);
    const text = readFileSync(join(dir, "abcdefgh", "adopted"), "utf8");
    expect(text).toBe(
      `${ADOPTED_HEADER}\ninstall abcdefgh\nrelease v1.2.0\nsha256 ${"a".repeat(64)}\nrecorded 2026-10-20T09:00:00Z\nend\n`,
    );
  });

  it("records nothing before genesis, without an adoption, or for a value outside its shape", () => {
    expect(adoptedRecord(status({ mode: "pre_genesis" }), NOW)).toBeNull();
    expect(adoptedRecord(status({ adopted: null }), NOW)).toBeNull();
    expect(adoptedRecord(status({ install_id: undefined }), NOW)).toBeNull();
    expect(adoptedRecord(status({ install_id: "../../x" }), NOW)).toBeNull();
    expect(adoptedRecord(status({ adopted: { ...R, version: "v1.2.0 rm" } }), NOW)).toBeNull();
    expect(adoptedRecord(status({ adopted: { ...R, version: "v1..2.0" } }), NOW)).toBeNull();
    expect(adoptedRecord(status({ adopted: { ...R, release_sha256: "A".repeat(64) } }), NOW)).toBeNull();
  });

  it("leaves the last record standing when the gate cannot be read", async () => {
    const dir = estate();
    await recordAdoption(() => Promise.resolve(status()), dir, NOW);
    const before = readFileSync(join(dir, "abcdefgh", "adopted"), "utf8");
    expect(await recordAdoption(() => Promise.reject(new Error("gate down")), dir, NOW + 3_600_000)).toBe(false);
    expect(readFileSync(join(dir, "abcdefgh", "adopted"), "utf8")).toBe(before);
  });

  it("is refreshed by a refresh that reached the gate (through the real dispatch)", async () => {
    const { setupDispatch } = await import("./dispatch.js");
    const dir = estate();
    writeFileSync(join(dir, "placeholder"), "");
    const { CREDENTIALS_PKG } = await import("./credentials.js");
    const loader = (pkg: string) => {
      if (pkg === CREDENTIALS_PKG) return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
      class GetCallerIdentityCommand {
        constructor(readonly input: unknown) {}
      }
      class STSClient {
        send() {
          return Promise.resolve({ Arn: "arn:aws:sts::123456789012:assumed-role/A/b", Account: "123456789012" });
        }
      }
      return Promise.resolve({ STSClient, GetCallerIdentityCommand });
    };
    const fail = () => Promise.reject(new Error("not used"));
    const code = await setupDispatch(["setup", "refresh", "--journal", dir], {
      env: { AWS_REGION: "eu-central-1" },
      stdout: () => undefined,
      stderr: () => undefined,
      exists: () => false,
      isTTY: false,
      now: () => NOW,
      loader,
      refreshGate: () => ({
        consoleLink: () => "https://console.example.invalid/",
        port: {
          reconcile: () => Promise.resolve({ ok: true, seq: 1, notices: [] }),
          consoleHealth: () => Promise.resolve("ok"),
          previousAdopted: () => Promise.resolve(null),
          status: () => Promise.resolve(status()),
          planStack: fail,
          planKube: fail,
          applyStack: fail,
          applyKube: fail,
          readback: () => Promise.resolve(false),
        },
      }),
    });
    expect(code).toBe(0);
    expect(readFileSync(join(dir, "abcdefgh", "adopted"), "utf8")).toContain("release v1.2.0");
  });
});
