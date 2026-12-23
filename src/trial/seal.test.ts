import { readFile, writeFile } from "node:fs/promises";
import { expect, it } from "vitest";
import { sha256Hex } from "../model/primitives.js";
import { canonical } from "../policy/canonical.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import vector from "./__fixtures__/receipt.v2.json" with { type: "json" };
import { sealedFixture } from "./__fixtures__/sealed.js";
import { fixture, manifest, refused, release, timestamp } from "./__fixtures__/snapshot.js";
import { releaseFor, variant } from "./__fixtures__/wire.js";
import { publishTrialSnapshot, readTrialSnapshot } from "./files.js";
import { trialSigner } from "./host-seal.js";
import { summarizeLedger } from "./receipts.js";
import { eraseTrialKeys, requireTrialSeal } from "./seal.js";
import { openTrialViewer } from "./serve.js";

const { keys, signatures } = vector;
const { body, bytes, evidence } = sealedFixture();
const payload = canonical(body);
const flip = (value: string) => (value.startsWith("A") ? "B" : "A") + value.slice(1);

async function published() {
  const directory = makeTempDir("trial-signed-");
  const file = await publishTrialSnapshot(directory, bytes, evidence, {
    now: timestamp,
    seal: {
      run: body.run,
      transcript: body.transcript,
      signer: {
        keys,
        seal(message) {
          expect(message).toBe(payload);
          return signatures;
        },
      },
    },
  });
  return { directory, file };
}

it("verifies the synthetic hybrid receipt and opens only with the independent host pins", async () => {
  requireTrialSeal(payload, signatures, keys);
  const { directory } = await published();
  await expect(readTrialSnapshot(directory, release, manifest)).rejects.toThrow();
  const viewer = await openTrialViewer({ directory, release, manifest, keys, now: () => timestamp });
  if (viewer.kind !== "open") throw Error(viewer.message);
  await viewer.close();
});

it.each(["classical", "pq"] as const)(
  "rejects a changed or missing %s signature even with a recomputed file digest",
  async (part) => {
    const altered = { ...signatures, [part]: flip(signatures[part]) };
    expect(() => requireTrialSeal(payload, altered, keys)).toThrow("TRIAL_SEAL_INVALID");
    expect(() => requireTrialSeal(payload, { ...signatures, [part]: undefined }, keys)).toThrow();
    expect(() => requireTrialSeal(payload, signatures, { ...keys, [part]: flip(keys[part]) })).toThrow();
    const { directory, file } = await published();
    const envelope = JSON.parse((await readFile(file, "utf8")).slice(65));
    const text = JSON.stringify({ ...envelope, signatures: altered });
    await writeFile(file, `${sha256Hex(text)}\n${text}`);
    await expect(readTrialSnapshot(directory, release, manifest, keys)).rejects.toThrow("TRIAL_SEAL_INVALID");
    expect(await openTrialViewer({ directory, release, manifest, keys, now: () => timestamp })).toMatchObject({
      kind: "refused",
      reason: "invalid",
    });
  },
);

it("binds the run, the transcript, the entire report and its retention to the signature", () => {
  for (const change of [
    { run: body.run.replace("b", "d") },
    { transcript: "d".repeat(128) },
    { snapshot: { ...body.snapshot, retained: true } },
    { snapshot: { ...body.snapshot, report: "" } },
  ]) {
    expect(() => requireTrialSeal(canonical({ ...body, ...change }), signatures, keys)).toThrow("TRIAL_SEAL_INVALID");
  }
});

it("never accepts a legacy file when the host supplied hybrid pins", async () => {
  const directory = makeTempDir("trial-unsigned-");
  await publishTrialSnapshot(directory, bytes, evidence, { now: timestamp });
  await expect(readTrialSnapshot(directory, release, manifest, keys)).rejects.toThrow();
});

it("requires exact re-encoding even with matching signatures and a fresh file digest", async () => {
  const { directory, file } = await published();
  const text = `${(await readFile(file, "utf8")).slice(65)} `;
  await writeFile(file, `${sha256Hex(text)}\n${text}`);
  await expect(readTrialSnapshot(directory, release, manifest, keys)).rejects.toThrow("TRIAL_SEAL_ENCODING");
});

it("binds the run before invoking the signer", async () => {
  const directory = makeTempDir("trial-run-");
  const signer = {
    keys,
    seal: () => {
      throw new Error("signed the wrong run");
    },
  };
  await expect(
    publishTrialSnapshot(directory, bytes, evidence, {
      now: timestamp,
      seal: {
        run: body.run.replace("b", "d"),
        transcript: body.transcript,
        signer,
      },
    }),
  ).rejects.toThrow("TRIAL_RUN_MISMATCH");
});

it("checks the publisher signature before storing a receipt", async () => {
  const directory = makeTempDir("trial-self-check-");
  const signer = { keys, seal: () => ({ ...signatures, pq: flip(signatures.pq) }) };
  await expect(
    publishTrialSnapshot(directory, bytes, evidence, {
      now: timestamp,
      seal: {
        run: body.run,
        transcript: body.transcript,
        signer,
      },
    }),
  ).rejects.toThrow("TRIAL_SEAL_INVALID");
  expect(await readTrialSnapshot(directory, release, manifest, keys)).toBeNull();
});

it("checks operations named only by a local refusal and its receipt", async () => {
  const directory = makeTempDir("trial-operation-");
  const { report } = fixture();
  const restricted = variant(manifest, (op) => (op.id === refused ? { commands: ["post-quantum"] } : {}));
  const binding = releaseFor(restricted);
  const manifestSha256 = binding.manifestSha256;
  const attempts = report.attempts.map((row) => ({ ...row, manifestSha256 }));
  const localRefusals = report.localRefusals.map((row) => ({ ...row, manifestSha256 }));
  const receipts = report.receipts.map((row) => ({ ...row, manifestSha256 }));
  const raw = Buffer.from(JSON.stringify({ ...report, release: binding, attempts, localRefusals, receipts }));
  await expect(
    publishTrialSnapshot(directory, raw, {
      ...evidence,
      manifest: restricted,
      release: binding,
      manifestSha256,
      ledger: summarizeLedger(attempts, localRefusals),
    }),
  ).rejects.toThrow("TRIAL_SNAPSHOT_OPERATION");
});

it("seals with a fresh working host signer and requires both authenticators", () => {
  const signer = trialSigner();
  try {
    const signed = signer.seal(payload);
    requireTrialSeal(payload, signed, signer.keys);
    if (process.versions.node.startsWith("22.")) expect("tag" in signed).toBe(true);
    if (Number(process.versions.node.split(".")[0]) >= 24) expect("pq" in signed).toBe(true);
    for (const [part, value] of Object.entries(signed)) {
      for (const replacement of [undefined, value.slice(4), flip(value)]) {
        expect(() => requireTrialSeal(payload, { ...signed, [part]: replacement }, signer.keys)).toThrow();
      }
    }
    expect(() => requireTrialSeal(`${payload} `, signed, signer.keys)).toThrow();
    if ("macKey" in signer.keys && "tag" in signed) {
      const otherKey = Buffer.alloc(32, 1);
      expect(() => requireTrialSeal(payload, signed, { classical: signer.keys.classical, macKey: otherKey })).toThrow();
      expect(() =>
        requireTrialSeal(payload, { classical: signed.classical, pq: signatures.pq }, signer.keys),
      ).toThrow();
      expect(() => requireTrialSeal(payload, { classical: signatures.classical, tag: signed.tag }, keys)).toThrow();
      expect(() =>
        requireTrialSeal(payload, { ...signed, tag: Buffer.alloc(65).toString("base64") }, signer.keys),
      ).toThrow("TRIAL_SEAL_INVALID");
    }
  } finally {
    eraseTrialKeys(signer.keys);
  }
});

it.each([
  {
    name: "Node 22 unsupported provider falls back to per-look MAC",
    nodeVersion: "22.22.0",
    errorCode: "ERR_OSSL_EVP_PROVIDER_SIGNATURE_NOT_SUPPORTED",
    expected: "mac",
  },
  {
    name: "Node 22 other signing error refuses instead of falling back",
    nodeVersion: "22.22.0",
    errorCode: "ERR_OSSL_INTERNAL_FAILURE",
    expected: "throws",
  },
  {
    name: "Node 24 unsupported provider refuses instead of falling back",
    nodeVersion: "24.7.0",
    errorCode: "ERR_OSSL_EVP_PROVIDER_SIGNATURE_NOT_SUPPORTED",
    expected: "throws",
  },
  {
    name: "Node 24 native ML-DSA signing uses pq mode without MAC key",
    nodeVersion: "24.7.0",
    errorCode: null,
    expected: "pq",
  },
] as const)("enforces the signing mode gate: $name", ({ nodeVersion, errorCode, expected }) => {
  const pqSig = Buffer.from(signatures.pq, "base64");
  const signPq = () => {
    if (errorCode) {
      const err = new Error(errorCode) as Error & { code: string };
      err.code = errorCode;
      throw err;
    }
    return pqSig;
  };
  if (expected === "throws") {
    expect(() => trialSigner({ nodeVersion, signPq })).toThrow(errorCode ?? "");
    return;
  }
  const checked: string[] = [];
  const signer = trialSigner({
    nodeVersion,
    signPq,
    verifySeal: (bodyText, sealValue, sealKeys) => {
      if (
        "pq" in sealKeys &&
        typeof sealValue === "object" &&
        sealValue !== null &&
        "pq" in sealValue &&
        typeof sealValue.pq === "string"
      ) {
        checked.push(bodyText);
        expect(Buffer.from(sealValue.pq, "base64").equals(pqSig)).toBe(true);
        return;
      }
      requireTrialSeal(bodyText, sealValue, sealKeys);
    },
  });
  try {
    const signed = signer.seal(payload);
    if (expected === "mac") {
      expect("macKey" in signer.keys && "tag" in signed).toBe(true);
      expect("pq" in signer.keys || "pq" in signed).toBe(false);
      requireTrialSeal(payload, signed, signer.keys);
    } else {
      expect("pq" in signer.keys && "pq" in signed).toBe(true);
      expect("macKey" in signer.keys || "tag" in signed).toBe(false);
      expect(checked).toEqual(["preflight"]);
      expect("pq" in signed ? signed.pq : "").toBe(signatures.pq);
    }
  } finally {
    eraseTrialKeys(signer.keys);
  }
});

it("generates a distinct ephemeral MAC key for each look", () => {
  const unsupported = () => {
    const err = new Error("unsupported") as Error & { code: string };
    err.code = "ERR_OSSL_EVP_PROVIDER_SIGNATURE_NOT_SUPPORTED";
    throw err;
  };
  const first = trialSigner({ nodeVersion: "22.22.0", signPq: unsupported });
  const second = trialSigner({ nodeVersion: "22.22.0", signPq: unsupported });
  try {
    if (!("macKey" in first.keys) || !("macKey" in second.keys)) throw new Error("expected MAC keys");
    expect(first.keys.macKey.length).toBe(32);
    expect(second.keys.macKey.length).toBe(32);
    expect(first.keys.macKey.equals(second.keys.macKey)).toBe(false);
  } finally {
    eraseTrialKeys(first.keys);
    eraseTrialKeys(second.keys);
  }
});
