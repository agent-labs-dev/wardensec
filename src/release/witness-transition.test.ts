import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { CHAIN_ROOT2, distinctPair, G1 } from "./__fixtures__/chain.js";
import { FIXTURE_VERIFIER_SHA256, fixtureTransition } from "./__fixtures__/hybrid-transition.js";
import { aged, checkpoint, companionRoot, witnessFixture, witnessRoot } from "./__fixtures__/witness.js";
import companion from "./__fixtures__/witness-companion.json" with { type: "json" };
import vectors from "./__fixtures__/witness-transition.v1.json" with { type: "json" };
import {
  TRANSITION_NAMESPACE,
  transitionMessage,
  verifyHistoricalWitnessUpgrade,
  verifyHybridTransition,
} from "./hybrid-transition.js";
import { parseIndex } from "./index.js";
import { parseRoot, sha256Hex } from "./root.js";
import { verifyReleaseWitness } from "./witness.js";

function transitionFixture() {
  const fixture = witnessFixture();
  const transition = Buffer.from(
    fixtureTransition(vectors.keyLines)
      .toString("ascii")
      .replace(/^root .+$/m, `root ${sha256Hex(witnessRoot)}`),
  );
  const file = (name: string, files: ReadonlyMap<string, Uint8Array> = fixture.files) => {
    const bytes = files.get(name);
    if (bytes === undefined) throw new Error(`missing fixture file ${name}`);
    return bytes;
  };
  const sigs = (prefix: string) =>
    [...fixture.files].filter(([name]) => name.startsWith(`${prefix}.`) && name.endsWith(".sig"));
  const pq = (subject: keyof typeof vectors.signatures) =>
    vectors.signatures[subject].map(({ kid, sig }) => ({ kid, bytes: Buffer.from(sig, "base64url") }));
  const witnessFiles = fixture.proof(fixture.rows);
  const bundle = {
    builtInRoot: fixture.builtInRoot,
    roots: [{ bytes: witnessRoot, sigs: sigs("root/2.txt").map(([, signature]) => signature) }],
    index: [{ bytes: fixture.index, sigs: sigs("index.txt").map(([, signature]) => signature) }],
    release: {
      bytes: file("release.txt"),
      manifest: fixture.manifest,
      signatures: sigs("release.txt").map(([name, bytes]) => ({ name: name.split(".")[2] ?? "", bytes })),
    },
    transition,
    previousRootSignatures: distinctPair(G1).map((key) =>
      Buffer.from(key.sign(transitionMessage("transition", transition, witnessRoot), TRANSITION_NAMESPACE)),
    ),
    pq: {
      transition: pq("transition"),
      index: pq("index"),
      release: pq("release"),
    },
  };
  const witness = {
    journal: file("witness/journal.txt", witnessFiles),
    logSignature: file("witness/log.sig", witnessFiles),
    signatures: new Map(fixture.witnesses.map(({ kid }) => [kid, file(`witness/${kid}.sig`, witnessFiles)])),
  };
  const pin = {
    transitionSha256: sha256Hex(transition),
    verifierSha256: FIXTURE_VERIFIER_SHA256,
    minimumEpoch: 1,
    witness: fixture.pin,
  };
  return { bundle, witness, pin, rows: fixture.rows };
}

const { bundle, witness, pin, rows } = transitionFixture();

describe("offline launcher and installer transition", () => {
  it("accepts the witnessed hybrid release and returns the checkpoint to retain", () => {
    expect(verifyHybridTransition({ ...bundle, witness }, pin, aged)).toMatchObject({
      ok: true,
      witness: checkpoint(rows),
    });
  });

  it.each(["absent proof", "absent pin", "one witness", "wrong log signature", "stored checkpoint fork"] as const)(
    "refuses %s after valid release and transition quorums",
    (kind) => {
      const altered = {
        ...witness,
        ...(kind === "one witness" ? { signatures: new Map([...witness.signatures].slice(0, 1)) } : {}),
        ...(kind === "wrong log signature" ? { logSignature: Buffer.alloc(64) } : {}),
      };
      const { witness: witnessPin, ...classicalPin } = pin;
      expect(
        verifyHybridTransition(
          kind === "absent proof" ? bundle : { ...bundle, witness: altered },
          kind === "absent pin"
            ? classicalPin
            : kind === "stored checkpoint fork"
              ? { ...pin, witness: { ...witnessPin, previous: { size: rows.length, head: "b".repeat(64) } } }
              : pin,
          aged,
          { earlyRelease: "v1.4.2" },
        ),
      ).toEqual({ ok: false, code: "WITNESS_REQUIRED" });
    },
  );

  it("grandfathers only the exact already adopted alpha.4 upgrade source", () => {
    const release = readFileSync(new URL("./__fixtures__/release-records/v0.1.0-alpha.4.txt", import.meta.url));
    const source = {
      verifiedRootSha256: "0738a5244a651946b3d66ab0fd179c09f6f96037700bf641124dfbf750eacb1a",
      release,
      adoptedReleaseSha256: sha256Hex(release),
    };
    expect(verifyHistoricalWitnessUpgrade({ ...bundle, witness }, pin, aged, source)).toMatchObject({ ok: true });
    for (const changed of [
      { ...source, adoptedReleaseSha256: sha256Hex(bundle.release.bytes) },
      { ...source, verifiedRootSha256: sha256Hex(CHAIN_ROOT2) },
      { ...source, release: bundle.release.bytes },
    ]) {
      expect(verifyHistoricalWitnessUpgrade({ ...bundle, witness }, pin, aged, changed)).toEqual({
        ok: false,
        code: "TRANSITION_UPGRADE_SOURCE",
      });
    }
    expect(verifyHistoricalWitnessUpgrade(bundle, pin, aged, source)).toEqual({ ok: false, code: "WITNESS_REQUIRED" });
  });
});

it("requires the declared companion on a checkpoint with valid classical signatures", () => {
  const { kid, root } = companionRoot(Buffer.from(companion.spki, "base64"));
  const fixture = witnessFixture({ root });
  const parsed = parseRoot(root);
  const index = parseIndex(fixture.index);
  if (!parsed.ok || !index.ok || !index.index.releases[0]) throw new Error("invalid witness fixture");
  const release = index.index.releases[0];
  const files = fixture.proof(fixture.rows);
  function read(name: string) {
    const file = files.get(`witness/${name}`);
    if (!file) throw new Error(`missing ${name}`);
    return file;
  }
  const signatures = new Map(fixture.witnesses.map((k) => [k.kid, read(`${k.kid}.sig`)]));
  const check = () =>
    verifyReleaseWitness(
      parsed.root,
      release,
      index.index,
      {
        journal: read("journal.txt"),
        logSignature: read("log.sig"),
        signatures,
      },
      fixture.pin,
      { now: aged },
    );
  const refusal = { ok: false, code: "WITNESS_REQUIRED", detail: "checkpoint signatures" };
  expect(check()).toEqual(refusal);
  const signature = Buffer.from(companion.signature, "base64");
  signatures.set(kid, signature);
  expect(check()).toMatchObject({ ok: true, checkpoint: checkpoint(fixture.rows) });
  signature[0] = (signature[0] ?? 0) ^ 1;
  expect(check()).toEqual(refusal);
});
