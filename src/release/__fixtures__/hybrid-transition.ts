import { TRANSITION_NAMESPACE, transitionMessage } from "../hybrid-transition.js";
import { INDEX_NAMESPACE } from "../index.js";
import { sha256Hex } from "../root.js";
import { RELEASE_NAMESPACE } from "../verify.js";
import { CHAIN_ROOT1, CHAIN_ROOT2, distinctPair, G1, G2, root2Sigs } from "./chain.js";
import { sampleRelease } from "./release.js";

export const FIXTURE_VERIFIER_SHA256 = sha256Hex(Buffer.from("offline verifier fixture"));
export const RELEASE = sampleRelease();
export const NOW = Date.parse("2027-04-05T00:00:00Z");
export const INDEX = Buffer.from(
  [
    "wardensec-index 1",
    "serial 1",
    "prev genesis",
    "root 2",
    "issued 2027-04-04T00:00:00Z",
    "expires 2027-06-01T00:00:00Z",
    `release ${RELEASE.manifest.release} ${RELEASE.manifest.seq} ${sha256Hex(RELEASE.text)} ${RELEASE.manifest.created} stable`,
    "minimum 1",
    `installer ${"e".repeat(64)}`,
    "end",
    "",
  ].join("\n"),
);

export function fixtureTransition(keyLines: readonly string[], epoch = 1): Buffer {
  return Buffer.from(
    [
      "wardensec-transition 1",
      `epoch ${epoch}`,
      "serial 2",
      `predecessor ${sha256Hex(CHAIN_ROOT1)}`,
      `root ${sha256Hex(CHAIN_ROOT2)}`,
      `verifier ${FIXTURE_VERIFIER_SHA256}`,
      "threshold root 2",
      "threshold release 2",
      ...[...keyLines].sort(),
      "end",
      "",
    ].join("\n"),
  );
}

export function fixtureCeremony(
  keyLines: readonly string[],
  signatureLines: Readonly<Record<"transition" | "index" | "release", readonly { kid: string; sig: string }[]>>,
) {
  const transition = fixtureTransition(keyLines);
  const sig = (key: (typeof G2.release)[number], bytes: Buffer, namespace: string) =>
    Buffer.from(key.sign(bytes, namespace));
  const releases = G2.release.slice(0, 2);
  return {
    builtInRoot: CHAIN_ROOT1,
    roots: [{ bytes: CHAIN_ROOT2, sigs: root2Sigs().map((s) => s.bytes) }],
    transition,
    previousRootSignatures: distinctPair(G1).map((key) =>
      sig(key, transitionMessage("transition", transition, CHAIN_ROOT2), TRANSITION_NAMESPACE),
    ),
    index: [{ bytes: INDEX, sigs: releases.map((key) => sig(key, INDEX, INDEX_NAMESPACE)) }],
    release: {
      bytes: RELEASE.text,
      manifest: RELEASE.json,
      signatures: releases.map((key) => ({ name: key.kid, bytes: sig(key, RELEASE.text, RELEASE_NAMESPACE) })),
    },
    pq: {
      transition: signatureLines.transition.map(({ kid, sig }) => ({ kid, bytes: Buffer.from(sig, "base64") })),
      index: signatureLines.index.map(({ kid, sig }) => ({ kid, bytes: Buffer.from(sig, "base64") })),
      release: signatureLines.release.map(({ kid, sig }) => ({ kid, bytes: Buffer.from(sig, "base64") })),
    },
  };
}
