import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { LAUNCHER_SETUP_TABLE } from "../../../tools/setup-cmd.js";
import { assumeUninstallInstaller, uninstallBucketPolicies } from "../../install/__fixtures__/uninstall-policy.js";
import { readTar } from "../../release/tar.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { SdkError, sdkLoader } from "../__fixtures__/sdk.js";
import type { ReleaseDirPort } from "../a03.js";
import { CREDENTIALS_PKG } from "../credentials.js";
import { type SetupDeps, setupDispatch } from "../dispatch.js";
import { HANDOFF_FILE } from "./handoff.js";

// (wiring audit 2, B8): `warden handoff org` runs writer over setup's own reads, in the hub account: the
// organisation, the hub stack's authority bucket and every record in it, the release directory the launcher verified,
// and the roots it mounted. Only AWS and the files are replaced.

const ACCOUNT = "123456789012";
const AUTHORITY = "wardensec-authority-123456789012-q2r3s4t5-g01";
const enc = (s: string) => new Uint8Array(Buffer.from(s));

function estate(o: { organisation?: boolean } = {}) {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))]);
  const records = L.hub.filter((v) => /^r\/[0-9]{12}\.json$/.test(v.key));
  const { loader, calls } = sdkLoader(
    {
      "organizations:DescribeOrganization": () => {
        if (o.organisation === false) throw new SdkError("AWSOrganizationsNotInUseException", 400);
        return { Organization: { Id: "o-abcdefghij" } };
      },
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackName: "wardensec-hub",
            StackId: `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stack/wardensec-hub/0b1c2d3e-1111-4222-8333-444455556666`,
            CreationTime: new Date("2026-10-01T00:00:00Z"),
            StackStatus: "UPDATE_COMPLETE",
            Parameters: [{ ParameterKey: "InstallId", ParameterValue: "q2r3s4t5" }],
            Outputs: [
              { OutputKey: "StateBucketName", OutputValue: `wardensec-state-${ACCOUNT}-q2r3s4t5` },
              { OutputKey: "AuthorityBucketName", OutputValue: AUTHORITY },
            ],
          },
        ],
      }),
      "s3:ListObjectVersions": () => ({
        Versions: records.map((v) => ({
          Key: v.key,
          VersionId: v.version_id,
          LastModified: new Date(v.lm),
          Size: (v.bytes as Uint8Array).byteLength,
          ETag: '"e"',
          StorageClass: "STANDARD",
          IsLatest: true,
        })),
        IsTruncated: false,
      }),
      "s3:GetObject": (i) => {
        const v = records.find((r) => r.key === i.Key && r.version_id === i.VersionId);
        if (v === undefined) throw new SdkError("NoSuchKey", 404);
        const bytes = v.bytes as Uint8Array;
        return { ContentLength: bytes.byteLength, Body: { transformToByteArray: async () => bytes } };
      },
    },
    { Account: ACCOUNT, Arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you` },
  );
  const guarded = uninstallBucketPolicies(ACCOUNT, "q2r3s4t5", () => true).sdk(loader);
  const written = new Map<string, Uint8Array>();
  const out: string[] = [];
  const err: string[] = [];
  // The release directory as the launcher mounts it: handoff reads its bytes only.
  const releaseDir = {
    bytes: {
      text: enc("release v1.4.0\n"),
      json: enc("{}"),
      sigs: [
        { file: "release.txt", kid: "k1", bytes: enc("sig-r") },
        { file: "index.txt", kid: "k1", bytes: enc("sig-i") },
      ],
      indexes: [{ serial: 3, bytes: enc("index 3\n") }],
    },
  } as unknown as ReleaseDirPort;
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1", AWS_PROFILE: "example-mfa", WARDEN_JOURNAL_DIR: "/journal" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: false,
    now: () => Date.parse("2026-10-23T10:00:00Z"),
    loader: (pkg) =>
      pkg === CREDENTIALS_PKG
        ? Promise.resolve({
            fromNodeProviderChain: () => async () => ({
              accessKeyId: "ASIAEXAMPLE",
              secretAccessKey: "example-secret",
              sessionToken: "t",
            }),
          })
        : guarded(pkg),
    awsTransport: async (req) => assumeUninstallInstaller(ACCOUNT, new URLSearchParams(req.body.toString())),
    releaseDir: () => releaseDir,
    trustFiles: {
      read: (p) => (p === "/trust/root-1.txt" ? enc("root 1\n") : null),
      list: (d) => (d === "/trust" ? ["root-1.txt", "state", "index.txt"] : []),
    },
    writeBytes: (p, b) => void written.set(p, b),
  };
  return { deps, calls, written, out, err, records };
}

describe("warden handoff org", () => {
  it("writes the bundle from the hub account's own reads, and says its sha256", async () => {
    const e = estate();
    expect(await setupDispatch(["setup", "handoff", "org"], e.deps)).toBe(0);
    const tar = e.written.get(`/journal/${HANDOFF_FILE}`);
    expect(tar).toBeDefined();
    const paths = readTar(Buffer.from(tar as Uint8Array)).map((x) => x.path);
    expect(paths).toEqual([
      ...e.records.map((r) => `authority/${r.key}`),
      "index/index-00000003.txt",
      "index/index.txt.k1.sig",
      "release/release.txt",
      "release/release.txt.k1.sig",
      "roots/root-1.txt",
    ]);
    const sha = createHash("sha256")
      .update(tar as Uint8Array)
      .digest("hex");
    expect(e.out.join("")).toContain(`sha256 ${sha}`);
    // Reads only: nothing in AWS was written.
    expect(e.calls.map((c) => `${c.service}:${c.action}`).filter((p) => !/:(Describe|List|Get)/.test(p))).toEqual([]);
  });

  it("returns success without an organization and requires its one sub-word", async () => {
    const e = estate({ organisation: false });
    expect(await setupDispatch(["setup", "handoff", "org"], e.deps)).toBe(0);
    expect(e.out.join("")).toContain("not needed for a single-account install");
    expect(e.calls.some((call) => call.service === "s3")).toBe(false);
    expect(e.written.size).toBe(0);
    const bare = estate();
    expect(await setupDispatch(["setup", "handoff"], bare.deps)).toBe(64);
    expect(bare.calls).toEqual([]);
  });

  // This test's subject changed: `org` is a launcher row too now, read only (src/setup/org/door.test.ts).
  it("is a launcher row now, and so is the read-only org", () => {
    expect(LAUNCHER_SETUP_TABLE["handoff org"]).toEqual({ tree: "own", argv: ["setup", "handoff", "org"] });
    expect(LAUNCHER_SETUP_TABLE.org.argv.slice(0, 2)).toEqual(["setup", "org"]);
  });
});
