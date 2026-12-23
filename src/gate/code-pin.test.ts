import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import { installHosting } from "../verifier/inputs.js";
import { gateAliasProof, gateArchiveProof } from "./code-pin.js";

const scope = {
  account: "111122223333",
  storeRegion: "us-east-1",
  installId: "abcd2345",
  releaseBucket: "wardensec-release-111122223333-abcd2345",
  protected: true,
};
const archive = Buffer.from("the signed install service");
const zip = { sha256: createHash("sha256").update(archive).digest("hex"), bytes: archive.length };

it("reads the version of the current protected object and compares the signed bytes", async () => {
  const getObject = vi.fn(() => Promise.resolve({ body: archive, versionId: "protected-version" }));
  const s3 = { getObject } as unknown as Parameters<typeof gateArchiveProof>[0];
  await expect(gateArchiveProof(s3, scope, zip, "protected-version")).resolves.toEqual({ kind: "proven" });
  expect(getObject).toHaveBeenCalledExactlyOnceWith(
    "wardensec-templates-111122223333-us-east-1-abcd2345",
    `code/${zip.sha256}`,
    { versionId: "protected-version", maxBytes: 64 * 1024 * 1024 },
  );
  getObject.mockResolvedValueOnce({ body: Buffer.from("not the signed bytes"), versionId: "protected-version" });
  await expect(gateArchiveProof(s3, scope, zip, "protected-version")).resolves.toMatchObject({
    kind: "mismatch",
    read: "gate package",
  });
});

it.each([new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null), new Error("version read failed")])(
  "keeps a failed protected Gate read inconclusive during an update",
  async (error) => {
    const getObject = vi.fn(() => Promise.reject(error));
    const s3 = { getObject } as unknown as Parameters<typeof gateArchiveProof>[0];
    await expect(gateArchiveProof(s3, scope, zip, "protected-version")).resolves.toMatchObject({
      kind: "unread",
      read: "gate package",
    });
    expect(getObject).toHaveBeenCalledTimes(1);
  },
);

const alias = { name: "live", functionVersion: "2", revisionId: "second", additionalVersionWeights: {} };
const page = (name: string, version: string, hex: string) => ({
  items: [
    { functionName: name, version: "$LATEST", codeSha256: Buffer.alloc(32, 9).toString("base64") },
    { functionName: name, version, codeSha256: Buffer.from(hex, "hex").toString("base64") },
  ],
  next: null,
});

it("pins a newer ECS release at the two deployed aliases and refuses an old digest", async () => {
  const older = "a".repeat(64);
  const newer = "b".repeat(64);
  const names = ["wardensec-gate", "wardensec-gate-retire"];
  const version = "2";
  const reads = {
    aliases: {
      getAlias: vi.fn((name: string) => {
        if (!names.includes(name)) throw new Error(`No such function ${name}`);
        return Promise.resolve(alias);
      }),
    },
    versions: {
      listVersions: vi.fn((name: string) => {
        if (!names.includes(name)) throw new Error(`No such function ${name}`);
        return Promise.resolve(page(name, version, newer));
      }),
    },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  const ecs = installHosting("ecs");
  expect(await gateAliasProof(reads, newer, ecs)).toEqual({ kind: "proven" });
  expect(await gateAliasProof(reads, older, ecs)).toMatchObject({ kind: "mismatch", read: "function alias" });
  expect(reads.versions.listVersions).toHaveBeenNthCalledWith(1, names[0], null);
  expect(reads.versions.listVersions).toHaveBeenNthCalledWith(2, names[1], null);
});

it("refuses an alias whose version a complete list does not hold, as a mismatch and never a wait", async () => {
  const hex = "b".repeat(64);
  const reads = {
    aliases: { getAlias: () => Promise.resolve(alias) },
    // Every page read, the alias held still, and its version 2 is not among them.
    versions: { listVersions: (name: string) => Promise.resolve(page(name, "1", hex)) },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(reads, hex, installHosting("ecs"))).toEqual({
    kind: "mismatch",
    read: "function alias",
    expected: "present",
    observed: "absent",
  });
});

it("refuses a function with more versions than the proof reads, as a mismatch and never a wait", async () => {
  const hex = "b".repeat(64);
  let n = 0;
  // Forty full pages and a marker for more: the alias's version could sit past the cap.
  const listVersions = vi.fn((name: string) => {
    n += 1;
    const items = Array.from({ length: 50 }, (_, i) => ({
      functionName: name,
      version: String(n * 50 + i + 10),
      codeSha256: Buffer.alloc(32, 1).toString("base64"),
    }));
    return Promise.resolve({ items, next: `m${n}` });
  });
  const reads = {
    aliases: { getAlias: () => Promise.resolve(alias) },
    versions: { listVersions },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(reads, hex, installHosting("ecs"))).toEqual({
    kind: "mismatch",
    read: "function alias",
    expected: "present",
    observed: "absent",
  });
  expect(listVersions).toHaveBeenCalledTimes(40);
  // A marker that repeats is AWS's answer gone wrong, not somebody's versions: that stays a read to retry.
  const looping = {
    aliases: { getAlias: () => Promise.resolve(alias) },
    versions: { listVersions: (name: string) => Promise.resolve({ ...page(name, "1", hex), next: "same" }) },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(looping, hex, installHosting("ecs"))).toEqual({ kind: "unread", read: "function alias" });
});

it("says a refused read is refused, and never a mismatch", async () => {
  const refused = new AwsError("lambda", "GetAlias", "denied", 403, "AccessDeniedException", null);
  const reads = {
    aliases: { getAlias: () => Promise.reject(refused) },
    versions: { listVersions: () => Promise.reject(new Error("not reached")) },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(reads, "b".repeat(64), installHosting("eks"))).toEqual({
    kind: "unread",
    read: "function alias",
    refused: true,
  });
  const throttled = new AwsError("lambda", "GetAlias", "throttled", 429, "TooManyRequestsException", null);
  (reads.aliases as { getAlias: unknown }).getAlias = () => Promise.reject(throttled);
  expect(await gateAliasProof(reads, "b".repeat(64), installHosting("eks"))).toEqual({
    kind: "unread",
    read: "function alias",
  });
});

it("reads every page of versions before it judges the alias's code", async () => {
  const hex = "c".repeat(64);
  const listVersions = vi.fn((name: string, marker: string | null) =>
    Promise.resolve(
      marker === null
        ? {
            items: [{ functionName: name, version: "1", codeSha256: Buffer.alloc(32, 1).toString("base64") }],
            next: "m1",
          }
        : page(name, "2", hex),
    ),
  );
  const reads = {
    aliases: { getAlias: () => Promise.resolve(alias) },
    versions: { listVersions },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(reads, hex, installHosting("ecs"))).toEqual({ kind: "proven" });
  expect(listVersions).toHaveBeenCalledWith("wardensec-gate", "m1");
});

it("reads every function after a refusal, so a refusal on one never hides a mismatch on another", async () => {
  const hex = "b".repeat(64);
  const refused = new AwsError("lambda", "GetAlias", "denied", 403, "AccessDeniedException", null);
  const getAlias = vi.fn((name: string) =>
    name === "wardensec-gate" ? Promise.reject(refused) : Promise.resolve(alias),
  );
  let retire = "c".repeat(64);
  const reads = {
    aliases: { getAlias },
    versions: {
      listVersions: (name: string) => Promise.resolve(page(name, "2", name === "wardensec-gate-retire" ? retire : hex)),
    },
  } as unknown as Parameters<typeof gateAliasProof>[0];
  expect(await gateAliasProof(reads, hex, installHosting("ecs"))).toEqual({
    kind: "mismatch",
    read: "function alias",
    expected: hex,
    observed: retire,
  });
  expect(getAlias).toHaveBeenCalledWith("wardensec-gate-retire", "live");
  // With nothing seen at other code, the refusal is what is said.
  retire = hex;
  expect(await gateAliasProof(reads, hex, installHosting("ecs"))).toEqual({
    kind: "unread",
    read: "function alias",
    refused: true,
  });
});
